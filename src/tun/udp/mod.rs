mod direct;
mod route;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Instant;

use awak::Task;
use futures_util::future::join_all;

use self::direct::DirectTable;
use self::route::RouteTable;
use super::device::Device;
use super::packet::{Datagram, FlowKey, encode_icmp_unreachable};
use super::router::{Route, Router};
use crate::addr::Address;
use crate::consts;
use crate::net::{Connector, canonical_addr};
use crate::udp::client::{self, Dialer};

/// Isolates `PROXY` UDP upstream sessions per `(peer, fake_dst)`:
/// - `fake_dst: None` shares one Full-Cone upstream session for all real-IP destinations;
/// - `fake_dst: Some(dst)` pins each Fake-IP destination to its own session so concurrent flows
///   on the same port (e.g. `:443`) never collide when restoring reply source addresses.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProxyKey {
    peer: SocketAddr,
    fake_dst: Option<SocketAddr>,
}

impl fmt::Display for ProxyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.fake_dst {
            Some(fake) => write!(f, "{} (fake {fake})", self.peer),
            None => self.peer.fmt(f),
        }
    }
}

/// Rewrites `udp::client::SessionTable` replies back into L3 UDP packets on `Device`.
struct Downstream {
    device: Weak<Device>,
}

impl client::Downstream<ProxyKey> for Downstream {
    fn poll_send_to(
        &self,
        cx: &mut Context,
        key: ProxyKey,
        source: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        let Some(device) = self.device.upgrade() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let src_addr = if let Some(fake_dst) = key.fake_dst {
            if fake_dst.is_ipv4() != key.peer.is_ipv4() {
                return Poll::Ready(Ok(()));
            }
            SocketAddr::new(fake_dst.ip(), source.port())
        } else if let Address::Socket(sa) = source {
            let canon = canonical_addr(*sa);
            if canon.is_ipv4() != key.peer.is_ipv4() {
                return Poll::Ready(Ok(()));
            }
            canon
        } else {
            return Poll::Ready(Ok(()));
        };

        if let Err(e) = Datagram::encode(src_addr, key.peer, payload, send_buf) {
            return Poll::Ready(Err(e));
        }
        device.poll_send(cx, send_buf)
    }

    async fn send_encoded(&self, _key: ProxyKey, packet: &[u8]) -> io::Result<()> {
        let Some(device) = self.device.upgrade() else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        device.send(packet).await
    }
}

/// Optional encrypted `PROXY` UDP session table (`None` when running in `Mode::TcpOnly`).
struct ProxyTable(Option<client::SessionTable<Downstream, ProxyKey>>);

impl ProxyTable {
    fn new(device: &Arc<Device>, dialer: Option<Dialer>) -> Self {
        Self(dialer.map(|dialer| {
            let downstream = Arc::new(Downstream {
                device: Arc::downgrade(device),
            });
            client::SessionTable::new(dialer, downstream)
        }))
    }

    fn send_to(
        &mut self,
        cx: &mut Context,
        peer: SocketAddr,
        fake_dst: Option<SocketAddr>,
        target: &Address,
        payload: &[u8],
    ) -> io::Result<()> {
        let Some(table) = self.0.as_mut() else {
            return Ok(());
        };
        let key = ProxyKey { peer, fake_dst };
        table.send_to(cx, key, target, payload)
    }

    fn flush_stalled(&mut self, cx: &mut Context) {
        if let Some(table) = self.0.as_mut() {
            table.flush_stalled(cx);
        }
    }

    fn sweep(&mut self, now: Instant) {
        if let Some(table) = self.0.as_mut() {
            table.sweep(now, consts::UDP_IDLE_TIMEOUT);
        }
    }

    async fn shutdown(&mut self) {
        if let Some(table) = self.0.as_mut() {
            table.shutdown().await;
        }
    }
}

/// TUN `:53` UDP DNS server answering local Fake-IP queries synchronously in place and
/// spawning bounded cancellable tasks only for upstream lookups or TUN TX backpressure.
struct DnsServer {
    device: Arc<Device>,
    router: Arc<Router>,
    send_buf: Vec<u8>,
    tasks: Vec<Task<()>>,
}

impl DnsServer {
    fn new(device: Arc<Device>, router: Arc<Router>) -> Self {
        Self {
            device,
            router,
            send_buf: Vec::with_capacity(512),
            tasks: Vec::new(),
        }
    }

    fn serve(&mut self, cx: &mut Context, dgram: Datagram<'_>) -> io::Result<()> {
        if let Some(resp) = self.router.try_exchange_dns(dgram.payload) {
            let flow = dgram.flow();
            if Datagram::encode(flow.dst, flow.src, &resp, &mut self.send_buf).is_ok()
                && self.device.poll_send(cx, &self.send_buf)?.is_pending()
                && self.can_spawn()
            {
                let pkt = self.send_buf.clone();
                let device = Arc::downgrade(&self.device);
                self.tasks.push(awak::spawn(async move {
                    if let Some(device) = device.upgrade() {
                        let _ = device.send(&pkt).await;
                    }
                }));
            }
            return Ok(());
        }

        if !self.can_spawn() {
            return Ok(());
        }
        let flow = dgram.flow();
        let query = dgram.payload.to_vec();
        let router = Arc::clone(&self.router);
        let device = Arc::downgrade(&self.device);
        self.tasks.push(awak::spawn(async move {
            if let Some(resp) = router.exchange_dns(&query).await
                && let Some(device) = device.upgrade()
            {
                let mut out = Vec::with_capacity(64 + resp.len());
                if Datagram::encode(flow.dst, flow.src, &resp, &mut out).is_ok() {
                    let _ = device.send(&out).await;
                }
            }
        }));
        Ok(())
    }

    fn sweep(&mut self) {
        self.tasks.retain(|t| !t.is_finished());
    }

    async fn shutdown(&mut self) {
        let tasks = std::mem::take(&mut self.tasks);
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }

    fn can_spawn(&mut self) -> bool {
        if self.tasks.len() >= consts::TUN_MAX_INFLIGHT_DNS {
            self.sweep();
        }
        self.tasks.len() < consts::TUN_MAX_INFLIGHT_DNS
    }
}

/// TUN UDP relay handling `:53` DNS queries, `PROXY` flows, and Full-Cone `DIRECT` sockets.
pub(super) struct Relay {
    device: Arc<Device>,
    dns: DnsServer,
    routes: RouteTable,
    proxy: ProxyTable,
    direct: DirectTable,
    icmp_buf: Vec<u8>,
}

impl Relay {
    pub(super) fn new(
        device: Arc<Device>,
        router: Arc<Router>,
        dialer: Option<Dialer>,
        connector: Connector,
    ) -> Self {
        let proxy = ProxyTable::new(&device, dialer);
        let dns = DnsServer::new(Arc::clone(&device), Arc::clone(&router));
        let routes = RouteTable::new(router, connector.clone());
        let direct = DirectTable::new(Arc::clone(&device), connector);

        Self {
            device,
            dns,
            routes,
            proxy,
            direct,
            icmp_buf: Vec::with_capacity(128),
        }
    }

    pub(super) fn flush_tx(&mut self, cx: &mut Context) -> io::Result<()> {
        self.proxy.flush_stalled(cx);
        self.direct.flush_stalled(cx);
        Ok(())
    }

    pub(super) fn ingest(
        &mut self,
        cx: &mut Context,
        dgram: Datagram<'_>,
        now: Instant,
    ) -> io::Result<()> {
        if dgram.dst.port() == 53 {
            return self.dns.serve(cx, dgram);
        }
        if let Some(route) = self.routes.resolve(&dgram, now) {
            self.dispatch(cx, dgram.flow(), &route, dgram.payload, Some(dgram.raw))?;
        }
        Ok(())
    }

    pub(super) fn step(&mut self, cx: &mut Context) -> io::Result<()> {
        for batch in self.routes.poll_resolved(cx) {
            match &batch.route {
                Route::Drop | Route::Unresolved => {}
                Route::Reject => self.send_icmp(cx, &batch.first_pkt)?,
                Route::Proxy(_) | Route::Direct { .. } => {
                    for (flow, pkt) in batch.packets {
                        self.dispatch(cx, flow, &batch.route, &pkt, None)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        self.dns.sweep();
        self.proxy.sweep(now);
        self.direct.sweep(now);
        self.routes.sweep(now);
    }

    pub(super) async fn shutdown(&mut self) {
        self.proxy.shutdown().await;
        self.direct.shutdown().await;
        self.dns.shutdown().await;
        self.routes.shutdown().await;
    }

    fn dispatch(
        &mut self,
        cx: &mut Context,
        flow: FlowKey,
        route: &Route,
        payload: &[u8],
        orig_pkt: Option<&[u8]>,
    ) -> io::Result<()> {
        match route {
            Route::Drop | Route::Unresolved => {}
            Route::Reject => {
                if let Some(raw) = orig_pkt {
                    self.send_icmp(cx, raw)?;
                }
            }
            Route::Proxy(target) => {
                let _ = self
                    .proxy
                    .send_to(cx, flow.src, target.fake_dst, &target.addr, payload);
            }
            Route::Direct { remote, fake_dst } => {
                let _ = self
                    .direct
                    .send_to(cx, flow.src, *fake_dst, *remote, payload);
            }
        }
        Ok(())
    }

    fn send_icmp(&mut self, cx: &mut Context, orig_pkt: &[u8]) -> io::Result<()> {
        if encode_icmp_unreachable(orig_pkt, &mut self.icmp_buf) {
            let _ = self.device.poll_send(cx, &self.icmp_buf)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use futures_util::task::noop_waker_ref;

    use super::*;

    #[test]
    fn disabled_proxy_table_is_silent_noop_across_lifecycle() {
        awak::block_on(async {
            let (dev, _peer) = Device::pair(1500).unwrap();
            let device = Arc::new(dev);
            let mut proxy = ProxyTable::new(&device, None);
            assert!(proxy.0.is_none());

            let mut cx = Context::from_waker(noop_waker_ref());
            let peer = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 50000));
            let target = Address::Socket((Ipv4Addr::new(93, 184, 216, 34), 443).into());

            proxy
                .send_to(&mut cx, peer, None, &target, b"dropped-in-tcp-only")
                .unwrap();
            proxy.flush_stalled(&mut cx);
            proxy.sweep(Instant::now());
            proxy.shutdown().await;
        });
    }
}
