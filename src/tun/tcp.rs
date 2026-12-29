use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use awak::time::{Delay, delay_for, timeout};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self as smol_tcp, SocketBuffer};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint, Ipv4Cidr, Ipv6Cidr};

use super::device::TunDevice;
use super::packet::{FlowKey, to_smol_ip};
use super::router::{Route, RoutePlan, Router};
use crate::net::Connector;
use crate::tcp;
use crate::tcp::client::Dialer;

const MAX_TCP_SESSIONS: usize = 1024;
const TCP_DATA_BUF_SIZE: usize = 64 * 1024;
const TCP_DNS_BUF_SIZE: usize = 8 * 1024;
const MAX_RX_PACKETS: usize = 512;
const MAX_TX_PACKETS: usize = 512;
const MAX_TX_HARD_CAP: usize = MAX_TX_PACKETS + MAX_RX_PACKETS;
const PKT_POOL_CAP: usize = 256;
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_READ_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_KEEPALIVE: SmolDuration = SmolDuration::from_secs(28);
const TCP_TIMEOUT: SmolDuration = SmolDuration::from_secs(75);

enum AcceptTarget {
    Dns,
    Flow(RoutePlan),
}

enum SynAction {
    Accept(AcceptTarget),
    Reject,
    Drop,
}

struct PendingHandshake {
    tuple: FlowKey,
    target: AcceptTarget,
    created_at: Instant,
}

/// Shared `smoltcp` socket table mediating between single-threaded `Relay` and `TunStream` tasks.
struct TcpTable {
    sockets: SocketSet<'static>,
    closing: Vec<(SocketHandle, FlowKey)>,
    active_tuples: HashSet<FlowKey>,
    waker: Option<Waker>,
    dirty: bool,
}

impl TcpTable {
    fn new() -> Self {
        Self {
            sockets: SocketSet::new(Vec::new()),
            closing: Vec::new(),
            active_tuples: HashSet::new(),
            waker: None,
            dirty: false,
        }
    }

    fn register_waker(&mut self, waker: &Waker) {
        if !self.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.waker = Some(waker.clone());
        }
    }

    fn is_dirty(&self) -> bool {
        self.dirty
    }

    fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn can_accept(&mut self, tuple: FlowKey) -> bool {
        self.reap_closed();
        !self.active_tuples.contains(&tuple) && self.sockets.iter().count() < MAX_TCP_SESSIONS
    }

    fn add_socket(&mut self, tuple: FlowKey, sock: smol_tcp::Socket<'static>) -> SocketHandle {
        self.active_tuples.insert(tuple);
        self.sockets.add(sock)
    }

    fn socket_state(&self, handle: SocketHandle) -> smol_tcp::State {
        self.sockets.get::<smol_tcp::Socket>(handle).state()
    }

    fn remove_socket(&mut self, handle: SocketHandle, tuple: FlowKey) {
        self.sockets.remove(handle);
        self.active_tuples.remove(&tuple);
    }

    fn abort_socket(&mut self, handle: SocketHandle, tuple: FlowKey) {
        self.sockets.get_mut::<smol_tcp::Socket>(handle).abort();
        self.closing.push((handle, tuple));
        self.mark_dirty();
    }

    fn close_write(&mut self, handle: SocketHandle) {
        self.sockets.get_mut::<smol_tcp::Socket>(handle).close();
        self.mark_dirty();
    }

    fn release_stream(&mut self, handle: SocketHandle, tuple: FlowKey, write_closed: bool) {
        let sock = self.sockets.get_mut::<smol_tcp::Socket>(handle);
        if !write_closed {
            sock.close();
        }
        if matches!(
            sock.state(),
            smol_tcp::State::Closed | smol_tcp::State::TimeWait
        ) {
            self.sockets.remove(handle);
            self.active_tuples.remove(&tuple);
        } else {
            self.closing.push((handle, tuple));
            self.mark_dirty();
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        handle: SocketHandle,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let sock = self.sockets.get_mut::<smol_tcp::Socket>(handle);
        if sock.can_recv() {
            let n = sock.recv_slice(buf).unwrap_or(0);
            self.mark_dirty();
            return Poll::Ready(Ok(n));
        }
        if !sock.may_recv() {
            return match sock.recv_slice(&mut []) {
                Ok(_) | Err(smol_tcp::RecvError::Finished) => Poll::Ready(Ok(0)),
                Err(smol_tcp::RecvError::InvalidState) => {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
                }
            };
        }
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        handle: SocketHandle,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let sock = self.sockets.get_mut::<smol_tcp::Socket>(handle);
        if sock.can_send() {
            let n = sock
                .send_slice(buf)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            self.mark_dirty();
            return Poll::Ready(Ok(n));
        }
        if !sock.may_send() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        sock.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn reap_closed(&mut self) {
        let Self {
            sockets,
            closing,
            active_tuples,
            ..
        } = self;
        closing.retain(|&(handle, tuple)| {
            let sock = sockets.get::<smol_tcp::Socket>(handle);
            if matches!(
                sock.state(),
                smol_tcp::State::Closed | smol_tcp::State::TimeWait
            ) {
                sockets.remove(handle);
                active_tuples.remove(&tuple);
                false
            } else {
                true
            }
        });
    }

    fn poll_iface(&mut self, iface: &mut Interface, now: SmolInstant, dev: &mut SmolDevice) {
        let _ = iface.poll(now, dev, &mut self.sockets);
    }

    fn poll_delay(&self, iface: &mut Interface, now: SmolInstant) -> Option<SmolDuration> {
        iface.poll_delay(now, &self.sockets)
    }
}

struct SmolDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
    tx_stalled: bool,
}

impl SmolDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            rx_pool: Vec::new(),
            tx_pool: Vec::new(),
            tx_stalled: false,
        }
    }

    fn max_pooled_cap(&self) -> usize {
        self.mtu.max(2048)
    }

    fn can_ingest(&self) -> bool {
        self.rx_queue.len() < MAX_RX_PACKETS && self.tx_queue.len() < MAX_TX_HARD_CAP
    }

    fn push_rx(&mut self, pkt: &[u8]) {
        if !self.can_ingest() {
            return;
        }
        let mut buf = self
            .rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu));
        buf.clear();
        buf.extend_from_slice(pkt);
        self.rx_queue.push_back(buf);
    }

    fn has_pending_rx(&self) -> bool {
        !self.rx_queue.is_empty() && self.tx_queue.len() < MAX_TX_HARD_CAP
    }

    fn rx_drained(&self) -> bool {
        self.rx_queue.is_empty()
    }

    fn can_resume_tx(&self) -> bool {
        self.tx_stalled && self.tx_queue.len() < MAX_TX_PACKETS
    }

    fn clear_stall_if_ready(&mut self) {
        if self.tx_queue.len() < MAX_TX_PACKETS {
            self.tx_stalled = false;
        }
    }

    fn poll_flush_tx(&mut self, cx: &mut Context<'_>, tun: &TunDevice) -> Poll<io::Result<()>> {
        while let Some(pkt) = self.tx_queue.front() {
            ready!(tun.poll_send(cx, pkt))?;
            let sent = self.tx_queue.pop_front().unwrap();
            self.recycle_tx(sent);
        }
        Poll::Ready(Ok(()))
    }

    fn recycle_tx(&mut self, mut buf: Vec<u8>) {
        if self.tx_pool.len() < PKT_POOL_CAP && buf.capacity() <= self.max_pooled_cap() {
            buf.clear();
            self.tx_pool.push(buf);
        }
    }
}

struct SmolRxToken<'a> {
    pkt: Vec<u8>,
    pool: &'a mut Vec<Vec<u8>>,
    max_cap: usize,
}

impl Drop for SmolRxToken<'_> {
    fn drop(&mut self) {
        if self.pool.len() < PKT_POOL_CAP && self.pkt.capacity() <= self.max_cap {
            let mut buf = std::mem::take(&mut self.pkt);
            buf.clear();
            self.pool.push(buf);
        }
    }
}

impl RxToken for SmolRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.pkt)
    }
}

struct SmolTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
    mtu: usize,
}

impl TxToken for SmolTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut pkt = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(len)));
        pkt.resize(len, 0);
        let res = f(&mut pkt);
        self.queue.push_back(pkt);
        res
    }
}

impl Device for SmolDevice {
    type RxToken<'a> = SmolRxToken<'a>;
    type TxToken<'a> = SmolTxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= MAX_TX_HARD_CAP {
            self.tx_stalled = true;
            return None;
        }
        let max_cap = self.max_pooled_cap();
        let pkt = self.rx_queue.pop_front()?;
        Some((
            SmolRxToken {
                pkt,
                pool: &mut self.rx_pool,
                max_cap,
            },
            SmolTxToken {
                queue: &mut self.tx_queue,
                pool: &mut self.tx_pool,
                mtu: self.mtu,
            },
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TX_PACKETS {
            self.tx_stalled = true;
            return None;
        }
        Some(SmolTxToken {
            queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
            mtu: self.mtu,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Async TCP stream backed directly by a `smoltcp` socket ring buffer.
struct TunStream {
    handle: Option<SocketHandle>,
    write_closed: bool,
    tuple: FlowKey,
    table: Arc<Mutex<TcpTable>>,
}

impl TunStream {
    fn new(handle: SocketHandle, tuple: FlowKey, table: Arc<Mutex<TcpTable>>) -> Self {
        Self {
            handle: Some(handle),
            write_closed: false,
            tuple,
            table,
        }
    }

    fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table.lock().unwrap().abort_socket(handle, self.tuple);
        }
    }

    fn silent_drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table.lock().unwrap().remove_socket(handle, self.tuple);
        }
    }
}

impl Drop for TunStream {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table
                .lock()
                .unwrap()
                .release_stream(handle, self.tuple, self.write_closed);
        }
    }
}

impl AsyncRead for TunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(handle) = self.handle else {
            return Poll::Ready(Ok(0));
        };
        self.table.lock().unwrap().poll_read(cx, handle, buf)
    }
}

impl AsyncWrite for TunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let handle = self
            .handle
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.table.lock().unwrap().poll_write(cx, handle, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            if let Some(handle) = self.handle {
                self.table.lock().unwrap().close_write(handle);
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// User-space `smoltcp` TCP/ICMP relay terminating L3 streams and forwarding via `Router`.
pub(super) struct Relay {
    epoch: Instant,
    tun: Arc<TunDevice>,
    router: Arc<Router>,
    proxy: Option<Dialer>,
    connector: Connector,
    smol: SmolDevice,
    iface: Interface,
    table: Arc<Mutex<TcpTable>>,
    handshakes: HashMap<SocketHandle, PendingHandshake>,
    timer: Option<(SmolInstant, Delay)>,
}

impl Relay {
    pub(super) fn new(
        tun: Arc<TunDevice>,
        tun_v4: Ipv4Addr,
        tun_v6: Ipv6Cidr,
        router: Arc<Router>,
        proxy: Option<Dialer>,
        connector: Connector,
    ) -> Self {
        let mut smol = SmolDevice::new(usize::from(tun.mtu()));
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut smol, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::Ipv4(Ipv4Cidr::new(tun_v4, 30)));
            let _ = list.push(IpCidr::Ipv6(tun_v6));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(tun_v4);
        let _ = iface.routes_mut().add_default_ipv6_route(tun_v6.address());

        Self {
            epoch: Instant::now(),
            tun,
            router,
            proxy,
            connector,
            smol,
            iface,
            table: Arc::new(Mutex::new(TcpTable::new())),
            handshakes: HashMap::new(),
            timer: None,
        }
    }

    pub(super) fn ingest(&mut self, pkt: &[u8], syn: Option<FlowKey>) {
        if !self.smol.can_ingest() {
            return;
        }

        let Some(tuple) = syn else {
            self.smol.push_rx(pkt);
            return;
        };

        if !self.table.lock().unwrap().can_accept(tuple) {
            self.smol.push_rx(pkt);
            return;
        }

        let target = match self.classify_syn(tuple) {
            SynAction::Drop => return,
            SynAction::Reject => {
                self.smol.push_rx(pkt);
                return;
            }
            SynAction::Accept(target) => target,
        };

        let buf_size = match target {
            AcceptTarget::Dns => TCP_DNS_BUF_SIZE,
            AcceptTarget::Flow(_) => TCP_DATA_BUF_SIZE,
        };
        let mut sock = smol_tcp::Socket::new(
            SocketBuffer::new(vec![0u8; buf_size]),
            SocketBuffer::new(vec![0u8; buf_size]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(TCP_KEEPALIVE));
        sock.set_timeout(Some(TCP_TIMEOUT));

        let listen_ep = IpListenEndpoint {
            addr: Some(to_smol_ip(tuple.dst.ip())),
            port: tuple.dst.port(),
        };
        if sock.listen(listen_ep).is_err() {
            self.smol.push_rx(pkt);
            return;
        }

        self.smol.push_rx(pkt);
        let handle = self.table.lock().unwrap().add_socket(tuple, sock);
        self.handshakes.insert(
            handle,
            PendingHandshake {
                tuple,
                target,
                created_at: Instant::now(),
            },
        );
        self.drive(Some(handle));
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        self.table.lock().unwrap().register_waker(cx.waker());
        let _ = self.smol.poll_flush_tx(cx, &self.tun)?;

        let timer_fired = self
            .timer
            .as_mut()
            .is_some_and(|(_, delay)| Pin::new(delay).poll(cx).is_ready());
        if timer_fired {
            self.timer = None;
        }

        let is_dirty = self.table.lock().unwrap().is_dirty();
        if self.smol.has_pending_rx() || is_dirty || timer_fired || self.smol.can_resume_tx() {
            self.drive(None);
            if let Some((_, delay)) = &mut self.timer
                && Pin::new(delay).poll(cx).is_ready()
            {
                self.timer = None;
                cx.waker().wake_by_ref();
            }
        }

        if self.smol.poll_flush_tx(cx, &self.tun)?.is_ready() && self.smol.can_resume_tx() {
            cx.waker().wake_by_ref();
        }
        Ok(())
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        if self.handshakes.is_empty() {
            return;
        }
        let mut table = self.table.lock().unwrap();
        self.handshakes.retain(|&handle, hs| {
            if now.saturating_duration_since(hs.created_at) >= TCP_HANDSHAKE_TIMEOUT {
                table.abort_socket(handle, hs.tuple);
                false
            } else {
                true
            }
        });
    }

    fn classify_syn(&self, tuple: FlowKey) -> SynAction {
        if tuple.dst.port() == 53 {
            return SynAction::Accept(AcceptTarget::Dns);
        }
        match self.router.plan_tcp(tuple) {
            RoutePlan::Ready(Route::Drop) => SynAction::Drop,
            RoutePlan::Ready(Route::Reject) => SynAction::Reject,
            plan => SynAction::Accept(AcceptTarget::Flow(plan)),
        }
    }

    fn drive(&mut self, pending_syn: Option<SocketHandle>) {
        let now = SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64);
        self.smol.clear_stall_if_ready();

        let (accepted, next_delay) = {
            let mut table = self.table.lock().unwrap();
            table.clear_dirty();
            table.poll_iface(&mut self.iface, now, &mut self.smol);

            if let Some(handle) = pending_syn
                && self.smol.rx_drained()
                && table.socket_state(handle) == smol_tcp::State::Listen
                && let Some(hs) = self.handshakes.remove(&handle)
            {
                table.remove_socket(handle, hs.tuple);
            }

            let accepted = collect_accepted(&mut self.handshakes, &mut table);
            table.reap_closed();
            let next_delay = table.poll_delay(&mut self.iface, now);
            (accepted, next_delay)
        };
        self.rearm_timer(now, next_delay);

        for (handle, tuple, target) in accepted {
            let stream = TunStream::new(handle, tuple, Arc::clone(&self.table));
            self.spawn_session(stream, target);
        }
    }

    fn rearm_timer(&mut self, now: SmolInstant, next_delay: Option<SmolDuration>) {
        match next_delay {
            Some(d) => {
                let target_at = now + d;
                if self
                    .timer
                    .as_ref()
                    .is_none_or(|(armed_at, _)| target_at != *armed_at)
                {
                    self.timer = Some((
                        target_at,
                        delay_for(Duration::from_micros(d.total_micros())),
                    ));
                }
            }
            None => self.timer = None,
        }
    }

    fn spawn_session(&self, stream: TunStream, target: AcceptTarget) {
        let router = Arc::clone(&self.router);
        match target {
            AcceptTarget::Dns => {
                awak::spawn(async move {
                    if let Err(e) = serve_dns(stream, &router).await {
                        log::debug!("TUN TCP DNS session ended: {e}");
                    }
                })
                .detach();
            }
            AcceptTarget::Flow(plan) => {
                let proxy = self.proxy.clone();
                let connector = self.connector.clone();
                awak::spawn(tunnel_flow(stream, plan, router, proxy, connector)).detach();
            }
        }
    }
}

fn collect_accepted(
    handshakes: &mut HashMap<SocketHandle, PendingHandshake>,
    table: &mut TcpTable,
) -> Vec<(SocketHandle, FlowKey, AcceptTarget)> {
    if handshakes.is_empty() {
        return Vec::new();
    }
    let ready: Vec<SocketHandle> = handshakes
        .keys()
        .copied()
        .filter(|&h| {
            matches!(
                table.socket_state(h),
                smol_tcp::State::Established
                    | smol_tcp::State::CloseWait
                    | smol_tcp::State::Closed
                    | smol_tcp::State::TimeWait
            )
        })
        .collect();

    let mut accepted = Vec::with_capacity(ready.len());
    for handle in ready {
        let Some(hs) = handshakes.remove(&handle) else {
            continue;
        };
        if matches!(
            table.socket_state(handle),
            smol_tcp::State::Established | smol_tcp::State::CloseWait
        ) {
            accepted.push((handle, hs.tuple, hs.target));
        } else {
            table.remove_socket(handle, hs.tuple);
        }
    }
    accepted
}

async fn serve_dns(mut stream: TunStream, router: &Router) -> io::Result<()> {
    let mut len_buf = [0u8; 2];
    let mut qbuf = Vec::new();
    while let Ok(res) = timeout(DNS_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
        if let Err(e) = res {
            return if e.kind() == io::ErrorKind::UnexpectedEof {
                Ok(())
            } else {
                Err(e)
            };
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen == 0 {
            return Ok(());
        }
        qbuf.resize(qlen, 0);
        timeout(DNS_READ_TIMEOUT, stream.read_exact(&mut qbuf)).await??;
        if let Some(resp) = router.exchange_dns(&qbuf).await
            && let Ok(rlen) = u16::try_from(resp.len())
        {
            stream.write_all(&rlen.to_be_bytes()).await?;
            stream.write_all(&resp).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

async fn tunnel_flow(
    mut client: TunStream,
    plan: RoutePlan,
    router: Arc<Router>,
    proxy: Option<Dialer>,
    connector: Connector,
) {
    let route = router.resolve(plan).await;

    let res: io::Result<()> = async {
        match route {
            Route::Reject | Route::Unresolved => {
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            }
            Route::Drop => {
                client.silent_drop();
                return Ok(());
            }
            Route::Proxy(target) => {
                let Some(dialer) = proxy.as_ref() else {
                    return Err(io::Error::from(io::ErrorKind::Unsupported));
                };
                let mut upstream = dialer.connect(&target.addr).await?;
                tcp::tunnel(&mut client, &mut upstream, dialer.max_payload_len()).await?;
            }
            Route::Direct { remote, .. } => {
                let mut upstream =
                    timeout(DIRECT_CONNECT_TIMEOUT, connector.connect_tcp(remote)).await??;
                let _ = upstream.set_nodelay(true);
                tcp::tunnel(&mut client, &mut upstream, tcp::COPY_BUFFER_SIZE).await?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = res {
        log::debug!(
            "TUN TCP flow {} -> {} aborted: {e}",
            client.tuple.src,
            client.tuple.dst
        );
        client.abort();
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};

    use super::*;
    use crate::config::TunConfig;
    use crate::tun::dns::{DnsEngine, FakeIpPool};
    use crate::tun::rule::RuleEngine;

    fn build_syn_v4(src: SocketAddr, dst: SocketAddr, seq: i32) -> Vec<u8> {
        let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
            unreachable!();
        };
        let caps = ChecksumCapabilities::default();
        let tcp_repr = TcpRepr {
            src_port: s.port(),
            dst_port: d.port(),
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(seq),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: *s.ip(),
            dst_addr: *d.ip(),
            next_header: smoltcp::wire::IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut out = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip = Ipv4Packet::new_unchecked(out.as_mut_slice());
        ip_repr.emit(&mut ip, &caps);
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &smoltcp::wire::IpAddress::Ipv4(*s.ip()),
            &smoltcp::wire::IpAddress::Ipv4(*d.ip()),
            &caps,
        );
        out
    }

    #[test]
    fn pending_syn_survives_tx_hard_cap_stall_and_completes_handshake() {
        awak::block_on(async {
            let snap = std::env::temp_dir().join(format!(
                "rabbit_tcp_syn_stall_test_{}.db",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&snap);
            let cfg = TunConfig {
                rules: vec!["FINAL,DIRECT".into()],
                fake_ip_snapshot: snap.clone(),
                ..TunConfig::default()
            };
            let connector = Connector::direct();
            let pool = Arc::new(
                FakeIpPool::new(cfg.ipv4_cidr, cfg.ipv6_cidr, &[], &cfg.fake_ip_snapshot).unwrap(),
            );
            let dns = Arc::new(DnsEngine::new(
                Arc::clone(&pool),
                connector.clone(),
                cfg.dns_upstream,
            ));
            let rules = RuleEngine::new(&cfg).unwrap();
            let router = Arc::new(Router::new(Arc::clone(&pool), dns, rules, false, false));
            let (dev, _peer) = TunDevice::pair(1500).unwrap();
            let mut relay = Relay::new(
                Arc::new(dev),
                pool.tun_v4(),
                pool.tun_v6_cidr(),
                router,
                None,
                connector,
            );

            // Saturate `tx_queue` one packet shy of `MAX_TX_HARD_CAP` and queue an unaccepted SYN
            // ahead of the incoming flow so `poll_iface` hits `MAX_TX_HARD_CAP` before consuming it.
            for _ in 0..(MAX_TX_HARD_CAP - 1) {
                relay.smol.tx_queue.push_back(vec![0u8; 20]);
            }
            let src_ip = Ipv4Addr::new(198, 18, 0, 1);
            let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
            let trigger_syn = build_syn_v4((src_ip, 40000).into(), (dst_ip, 80).into(), 1);
            relay.smol.push_rx(&trigger_syn);

            let flow = FlowKey {
                src: (src_ip, 40001).into(),
                dst: (dst_ip, 443).into(),
            };
            let target_syn = build_syn_v4(flow.src, flow.dst, 100);
            relay.ingest(&target_syn, Some(flow));

            assert_eq!(relay.handshakes.len(), 1);
            assert!(!relay.smol.rx_drained());

            // Drain `tx_queue` and resume `drive(None)`: the queued SYN must receive SYN-ACK, not RST.
            relay.smol.tx_queue.clear();
            relay.drive(None);

            assert!(relay.smol.rx_drained());
            assert_eq!(relay.handshakes.len(), 1);
            let reply_pkt = relay.smol.tx_queue.pop_front().unwrap();
            let ip = Ipv4Packet::new_checked(&reply_pkt).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert_eq!(tcp.src_port(), 443);
            assert_eq!(tcp.dst_port(), 40001);
            assert!(tcp.syn() && tcp.ack() && !tcp.rst());

            let _ = std::fs::remove_file(&snap);
        });
    }
}
