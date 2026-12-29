use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use bytes::Bytes;

use super::device::TunDevice;
use super::packet::{Datagram, FlowKey, encode_icmp_unreachable};
use super::router::{Route, RoutePlan, Router};
use crate::addr::Address;
use crate::net::Connector;
use crate::udp::AtomicInstant;
use crate::udp::client::{Dialer, Downstream, SessionManager};

const MAX_UDP_PAYLOAD: usize = 65_507;
const RECV_BUF_SIZE: usize = 65_536;
const MAX_SESSIONS: usize = 1024;
const MAX_PENDING_PER_FLOW: usize = 64;
const MAX_RESOLVING_FLOWS: usize = 256;
const MAX_INFLIGHT_DNS: usize = 256;

/// Bounded timestamped map evicting the least-recently-refreshed entry when at capacity.
struct TimedCache<K, V> {
    entries: HashMap<K, (V, Instant)>,
    capacity: usize,
}

impl<K: Eq + Hash + Copy, V> TimedCache<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    fn insert(&mut self, key: K, value: V) {
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, (value, Instant::now()));
    }

    fn remove(&mut self, key: &K) {
        self.entries.remove(key);
    }

    fn get_refresh(&mut self, key: &K) -> Option<&V> {
        self.entries.get_mut(key).map(|(val, ts)| {
            *ts = Instant::now();
            &*val
        })
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        if !self.entries.is_empty() {
            self.entries
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < idle);
        }
    }
}

/// Isolates `PROXY` UDP upstream sessions per `(client_src, fake_dst)`:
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

/// Rewrites `udp::client::SessionManager` replies back into L3 UDP packets on `TunDevice`.
struct TunDownstream {
    tun: Arc<TunDevice>,
}

impl Downstream<ProxyKey> for TunDownstream {
    async fn send_to(
        &self,
        key: ProxyKey,
        remote_src: &Address,
        payload: &[u8],
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        let src_addr = if let Some(fake_dst) = key.fake_dst {
            if fake_dst.is_ipv4() != key.peer.is_ipv4() {
                return Ok(());
            }
            SocketAddr::new(fake_dst.ip(), remote_src.port())
        } else if let Address::Socket(sa) = remote_src {
            let canon = SocketAddr::new(sa.ip().to_canonical(), sa.port());
            if canon.is_ipv4() != key.peer.is_ipv4() {
                return Ok(());
            }
            canon
        } else {
            return Ok(());
        };

        Datagram::encode(src_addr, key.peer, payload, scratch)?;
        self.tun.send(scratch).await
    }
}

type DirectKey = (SocketAddr, bool);

struct DirectSession {
    upstream: Arc<UdpSocket>,
    pending: VecDeque<(Bytes, SocketAddr)>,
    fake_remotes: Arc<Mutex<TimedCache<SocketAddr, IpAddr>>>,
    last_active: AtomicInstant,
    generation: u32,
    _reply_task: Task<()>,
}

impl DirectSession {
    fn bind(
        connector: &Connector,
        tun: &Arc<TunDevice>,
        client_src: SocketAddr,
        remote_is_v4: bool,
    ) -> io::Result<Self> {
        let (upstream, generation) = connector.bind_udp_tagged(remote_is_v4)?;
        let upstream = Arc::new(upstream);
        let last_active = AtomicInstant::new(Instant::now());
        let fake_remotes = Arc::new(Mutex::new(TimedCache::<SocketAddr, IpAddr>::new(
            MAX_SESSIONS,
        )));

        let reply_task = {
            let upstream = Arc::clone(&upstream);
            let tun = Arc::clone(tun);
            let fake_remotes = Arc::clone(&fake_remotes);
            let last_active = last_active.clone();
            awak::spawn(async move {
                let mut recv_buf = vec![0u8; RECV_BUF_SIZE];
                let mut pkt = Vec::new();
                loop {
                    let (n, raw_remote) = match upstream.recv_from(&mut recv_buf).await {
                        Ok((n, remote)) if n <= MAX_UDP_PAYLOAD => (n, remote),
                        Ok(_) => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };

                    last_active.update(Instant::now());
                    let remote = SocketAddr::new(raw_remote.ip().to_canonical(), raw_remote.port());
                    let fake_ip = fake_remotes.lock().unwrap().get_refresh(&remote).copied();
                    let src_addr = match fake_ip {
                        Some(ip) if ip.is_ipv4() == client_src.is_ipv4() => {
                            SocketAddr::new(ip, remote.port())
                        }
                        None if remote.is_ipv4() == client_src.is_ipv4() => remote,
                        _ => continue,
                    };

                    if Datagram::encode(src_addr, client_src, &recv_buf[..n], &mut pkt).is_ok()
                        && let Err(e) = tun.send(&pkt).await
                    {
                        log::debug!("TUN direct UDP reply to {client_src}: {e}");
                    }
                }
            })
        };

        Ok(Self {
            upstream,
            pending: VecDeque::new(),
            fake_remotes,
            last_active,
            generation,
            _reply_task: reply_task,
        })
    }

    fn update_fake_mapping(&self, remote: SocketAddr, fake_dst: Option<SocketAddr>) {
        let mut fakes = self.fake_remotes.lock().unwrap();
        match fake_dst {
            Some(fake) => fakes.insert(remote, fake.ip()),
            None => fakes.remove(&remote),
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some((pkt, remote)) = self.pending.front() {
            match ready!(self.upstream.poll_send_to(cx, pkt, *remote)) {
                Ok(_) => {
                    self.pending.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(e) => {
                    log::debug!("TUN direct UDP send to {remote}: {e}");
                    self.pending.pop_front();
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        remote: SocketAddr,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx)?.is_pending() {
            if self.pending.len() < MAX_PENDING_PER_FLOW {
                self.last_active.update(Instant::now());
                self.pending
                    .push_back((Bytes::copy_from_slice(payload), remote));
            }
            return Poll::Pending;
        }

        self.last_active.update(Instant::now());
        loop {
            match self.upstream.poll_send_to(cx, payload, remote) {
                Poll::Ready(Ok(_)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.pending
                        .push_back((Bytes::copy_from_slice(payload), remote));
                    return Poll::Pending;
                }
            }
        }
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

/// Bounded, NIC-generation-aware Full-Cone `DIRECT` UDP session table keyed by `(client_src, is_v4)`.
struct DirectSessions {
    tun: Arc<TunDevice>,
    connector: Connector,
    sessions: HashMap<DirectKey, DirectSession>,
    stalled: HashSet<DirectKey>,
}

impl DirectSessions {
    fn new(tun: Arc<TunDevice>, connector: Connector) -> Self {
        Self {
            tun,
            connector,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
        }
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        client_src: SocketAddr,
        fake_dst: Option<SocketAddr>,
        remote: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let key = (client_src, remote.is_ipv4());
        let current_gen = self.connector.generation();
        if let Some(existing) = self.sessions.get(&key)
            && existing.generation != current_gen
        {
            self.sessions.remove(&key);
            self.stalled.remove(&key);
        }

        if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_SESSIONS {
            self.evict_lru();
        }

        let session = match self.sessions.entry(key) {
            Entry::Occupied(occ) => occ.into_mut(),
            Entry::Vacant(vac) => vac.insert(DirectSession::bind(
                &self.connector,
                &self.tun,
                client_src,
                remote.is_ipv4(),
            )?),
        };
        session.update_fake_mapping(remote, fake_dst);

        match session.poll_send(cx, remote, payload) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Pending => {
                self.stalled.insert(key);
                Ok(())
            }
            Poll::Ready(Err(e)) => {
                log::debug!("TUN direct UDP send to {remote}: {e}");
                Err(e)
            }
        }
    }

    fn poll_stalled(&mut self, cx: &mut Context<'_>) {
        if self.stalled.is_empty() {
            return;
        }
        let current_gen = self.connector.generation();
        self.stalled.retain(|key| {
            let Some(session) = self.sessions.get_mut(key) else {
                return false;
            };
            if session.generation != current_gen {
                self.sessions.remove(key);
                return false;
            }
            match session.poll_flush(cx) {
                Poll::Pending => true,
                Poll::Ready(Ok(())) => false,
                Poll::Ready(Err(_)) => {
                    self.sessions.remove(key);
                    false
                }
            }
        });
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        let current_gen = self.connector.generation();
        self.sessions
            .retain(|_, s| s.generation == current_gen && s.active(now, idle));
        for session in self.sessions.values() {
            session.fake_remotes.lock().unwrap().sweep(now, idle);
        }
        if !self.stalled.is_empty() {
            self.stalled.retain(|key| self.sessions.contains_key(key));
        }
    }

    fn evict_lru(&mut self) {
        if let Some(victim) = self
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.last_active.get())
            .map(|(&key, _)| key)
        {
            self.sessions.remove(&victim);
            self.stalled.remove(&victim);
        }
    }
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ResolvingFlow {
    first_pkt: Vec<u8>,
    packets: VecDeque<Bytes>,
    task: Task<Route>,
}

/// TUN UDP relay handling `:53` DNS queries, `PROXY` flows, and Full-Cone `DIRECT` sockets.
pub(super) struct Relay {
    tun: Arc<TunDevice>,
    router: Arc<Router>,
    inflight_dns: Arc<AtomicUsize>,
    proxy: Option<SessionManager<TunDownstream, ProxyKey>>,
    direct: DirectSessions,
    resolving: HashMap<FlowKey, ResolvingFlow>,
    decisions: TimedCache<FlowKey, Route>,
}

impl Relay {
    pub(super) fn new(
        tun: Arc<TunDevice>,
        router: Arc<Router>,
        proxy_dialer: Option<Dialer>,
        connector: Connector,
    ) -> Self {
        let proxy = proxy_dialer.map(|dialer| {
            let downstream = Arc::new(TunDownstream {
                tun: Arc::clone(&tun),
            });
            SessionManager::new(dialer, downstream)
        });
        let direct = DirectSessions::new(Arc::clone(&tun), connector);

        Self {
            tun,
            router,
            inflight_dns: Arc::new(AtomicUsize::new(0)),
            proxy,
            direct,
            resolving: HashMap::new(),
            decisions: TimedCache::new(MAX_SESSIONS),
        }
    }

    pub(super) fn ingest(&mut self, cx: &mut Context<'_>, dgram: Datagram<'_>) {
        if dgram.dst.port() == 53 {
            self.spawn_dns(dgram);
            return;
        }

        let flow = dgram.flow();
        if let Some(entry) = self.resolving.get_mut(&flow) {
            if entry.packets.len() < MAX_PENDING_PER_FLOW {
                entry
                    .packets
                    .push_back(Bytes::copy_from_slice(dgram.payload));
            }
            return;
        }

        let pending = match self.router.plan_udp(flow) {
            RoutePlan::Ready(route) => {
                self.dispatch(cx, flow, &route, dgram.payload, Some(dgram.raw));
                return;
            }
            RoutePlan::Pending(pending) => pending,
        };

        if let Some(route) = self.decisions.get_refresh(&flow).cloned() {
            self.dispatch(cx, flow, &route, dgram.payload, Some(dgram.raw));
            return;
        }

        if self.resolving.len() >= MAX_RESOLVING_FLOWS {
            return;
        }
        let mut packets = VecDeque::with_capacity(4);
        packets.push_back(Bytes::copy_from_slice(dgram.payload));
        let first_pkt = dgram.raw[..dgram.raw.len().min(128)].to_vec();
        let router = Arc::clone(&self.router);
        let task = awak::spawn(async move { router.resolve_pending(pending).await });

        self.resolving.insert(
            flow,
            ResolvingFlow {
                first_pkt,
                packets,
                task,
            },
        );
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) {
        if let Some(proxy) = &mut self.proxy {
            proxy.poll_stalled(cx);
        }
        self.direct.poll_stalled(cx);

        if self.resolving.is_empty() {
            return;
        }
        let mut finished = Vec::new();
        for (&flow, entry) in &mut self.resolving {
            if let Poll::Ready(route) = Pin::new(&mut entry.task).poll(cx) {
                finished.push((flow, route));
            }
        }
        for (flow, route) in finished {
            let Some(entry) = self.resolving.remove(&flow) else {
                continue;
            };
            if !matches!(route, Route::Unresolved) {
                self.decisions.insert(flow, route.clone());
            }
            match &route {
                Route::Drop | Route::Unresolved => {}
                Route::Reject => self.send_icmp(cx, &entry.first_pkt),
                Route::Proxy(_) | Route::Direct { .. } => {
                    for pkt in entry.packets {
                        self.dispatch(cx, flow, &route, &pkt, None);
                    }
                }
            }
        }
    }

    pub(super) fn sweep(&mut self, now: Instant, idle: Duration) {
        if let Some(proxy) = &mut self.proxy {
            proxy.sweep(now, idle);
        }
        self.direct.sweep(now, idle);
        self.decisions.sweep(now, idle);
    }

    fn dispatch(
        &mut self,
        cx: &mut Context<'_>,
        flow: FlowKey,
        route: &Route,
        payload: &[u8],
        orig_pkt: Option<&[u8]>,
    ) {
        match route {
            Route::Drop | Route::Unresolved => {}
            Route::Reject => {
                if let Some(raw) = orig_pkt {
                    self.send_icmp(cx, raw);
                }
            }
            Route::Proxy(target) => {
                if let Some(proxy) = &mut self.proxy {
                    let key = ProxyKey {
                        peer: flow.src,
                        fake_dst: target.fake_dst,
                    };
                    let _ = proxy.poll_send_to(cx, key, &target.addr, payload);
                }
            }
            Route::Direct { remote, fake_dst } => {
                let _ = self
                    .direct
                    .poll_send_to(cx, flow.src, *fake_dst, *remote, payload);
            }
        }
    }

    fn send_icmp(&self, cx: &mut Context<'_>, orig_pkt: &[u8]) {
        let mut pkt = Vec::with_capacity(128);
        if encode_icmp_unreachable(orig_pkt, &mut pkt) {
            let _ = self.tun.poll_send(cx, &pkt);
        }
    }

    fn spawn_dns(&self, dgram: Datagram<'_>) {
        if self.inflight_dns.fetch_add(1, Ordering::Relaxed) >= MAX_INFLIGHT_DNS {
            self.inflight_dns.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let flow = dgram.flow();
        let query = dgram.payload.to_vec();
        let router = Arc::clone(&self.router);
        let tun = Arc::clone(&self.tun);
        let inflight = Arc::clone(&self.inflight_dns);
        awak::spawn(async move {
            let _guard = InflightGuard(inflight);
            if let Some(resp) = router.exchange_dns(&query).await {
                let mut out = Vec::with_capacity(64 + resp.len());
                if Datagram::encode(flow.dst, flow.src, &resp, &mut out).is_ok() {
                    let _ = tun.send(&out).await;
                }
            }
        })
        .detach();
    }
}
