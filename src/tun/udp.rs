use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::poll_fn;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use bytes::Bytes;
use futures_util::future::join_all;

use super::device::Device;
use super::packet::{Datagram, FlowKey, encode_icmp_unreachable};
use super::router::{Route, RoutePlan, Router, Target};
use crate::addr::Address;
use crate::consts;
use crate::net::{Connector, canonical_addr};
use crate::udp::client::{Dialer, Downstream, SessionTable};
use crate::udp::{AtomicInstant, is_transient_recv_error, with_bufs};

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

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn peek(&self, key: &K) -> Option<(&V, Instant)> {
        self.entries.get(key).map(|(val, ts)| (val, *ts))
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

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn get_refresh(&mut self, key: &K, now: Instant) -> Option<&V> {
        self.entries.get_mut(key).map(|(val, ts)| {
            *ts = now;
            &*val
        })
    }

    fn get_ttl(&self, key: &K, now: Instant, ttl: Duration) -> Option<&V> {
        self.entries
            .get(key)
            .and_then(|(val, ts)| (now.saturating_duration_since(*ts) < ttl).then_some(val))
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        if !self.entries.is_empty() {
            self.entries
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < idle);
        }
    }
}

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
struct TunDownstream {
    tun: Weak<Device>,
}

impl Downstream<ProxyKey> for TunDownstream {
    fn poll_send_to(
        &self,
        cx: &mut Context,
        key: ProxyKey,
        source: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        let Some(tun) = self.tun.upgrade() else {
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
        tun.poll_send(cx, send_buf)
    }

    async fn send_encoded(&self, _key: ProxyKey, packet: &[u8]) -> io::Result<()> {
        let Some(tun) = self.tun.upgrade() else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        tun.send(packet).await
    }
}

type DirectKey = (SocketAddr, bool);

struct DirectSession {
    upstream: Arc<UdpSocket>,
    pending: VecDeque<(SocketAddr, Bytes)>,
    fake_remotes: Arc<RwLock<TimedCache<SocketAddr, IpAddr>>>,
    last_active: AtomicInstant,
    generation: u32,
    reply_task: Task<()>,
}

impl DirectSession {
    fn bind(
        connector: &Connector,
        tun: &Arc<Device>,
        peer: SocketAddr,
        is_ipv4: bool,
    ) -> io::Result<Self> {
        let (upstream, generation) = connector.bind_udp_tagged(is_ipv4)?;
        let upstream = Arc::new(upstream);
        let last_active = AtomicInstant::new(Instant::now());
        let fake_remotes = Arc::new(RwLock::new(TimedCache::<SocketAddr, IpAddr>::new(
            consts::MAX_FAKE_REMOTES_PER_SESSION,
        )));
        let reply = DirectReply {
            upstream: Arc::clone(&upstream),
            tun: Arc::downgrade(tun),
            peer,
            fake_remotes: Arc::clone(&fake_remotes),
            last_active: last_active.clone(),
        };
        let reply_task = awak::spawn(async move {
            while let Some(pkt) = poll_fn(|cx| reply.poll_batch(cx)).await {
                let Some(tun) = reply.tun.upgrade() else {
                    break;
                };
                if let Err(e) = tun.send(&pkt).await {
                    log::debug!("TUN direct UDP reply to {}: {e}", reply.peer);
                }
            }
        });

        Ok(Self {
            upstream,
            pending: VecDeque::new(),
            fake_remotes,
            last_active,
            generation,
            reply_task,
        })
    }

    fn update_fake_mapping(&self, remote: SocketAddr, fake_dst: Option<SocketAddr>) {
        match fake_dst {
            None => {
                {
                    let fakes = self.fake_remotes.read().unwrap();
                    if fakes.is_empty() || fakes.peek(&remote).is_none() {
                        return;
                    }
                }
                self.fake_remotes.write().unwrap().remove(&remote);
            }
            Some(fake) => {
                let target_ip = fake.ip();
                if let Some((&ip, ts)) = self.fake_remotes.read().unwrap().peek(&remote)
                    && ip == target_ip
                    && ts.elapsed() < consts::FAKE_REMOTE_REFRESH_INTERVAL
                {
                    return;
                }
                self.fake_remotes.write().unwrap().insert(remote, target_ip);
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context) -> Poll<()> {
        while let Some((remote, pkt)) = self.pending.front() {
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
        Poll::Ready(())
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context,
        remote: SocketAddr,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx).is_pending() {
            if self.pending.len() < consts::MAX_PENDING_PACKETS {
                self.last_active.update(Instant::now());
                self.pending
                    .push_back((remote, Bytes::copy_from_slice(payload)));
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
                        .push_back((remote, Bytes::copy_from_slice(payload)));
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

struct DirectReply {
    upstream: Arc<UdpSocket>,
    tun: Weak<Device>,
    peer: SocketAddr,
    fake_remotes: Arc<RwLock<TimedCache<SocketAddr, IpAddr>>>,
    last_active: AtomicInstant,
}

impl DirectReply {
    fn poll_batch(&self, cx: &mut Context) -> Poll<Option<Box<[u8]>>> {
        with_bufs(|recv, send| {
            let mut batch_now = None;
            for _ in 0..consts::MAX_BATCH_PACKETS {
                let (n, raw_remote) = match self.upstream.poll_recv_from(cx, recv) {
                    Poll::Ready(Ok((n, remote))) if n <= consts::MAX_UDP_PAYLOAD_LEN => (n, remote),
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(e)) if is_transient_recv_error(&e) => continue,
                    Poll::Ready(Err(_)) => return Poll::Ready(None),
                    Poll::Pending => return Poll::Pending,
                };

                let now = *batch_now.get_or_insert_with(|| {
                    let now = Instant::now();
                    self.last_active.update(now);
                    now
                });
                let remote = canonical_addr(raw_remote);
                let fake_ip = self.lookup_fake_ip(&remote, now);
                let src_addr = match fake_ip {
                    Some(ip) if ip.is_ipv4() == self.peer.is_ipv4() => {
                        SocketAddr::new(ip, remote.port())
                    }
                    None if remote.is_ipv4() == self.peer.is_ipv4() => remote,
                    _ => continue,
                };

                let Some(tun) = self.tun.upgrade() else {
                    return Poll::Ready(None);
                };
                if Datagram::encode(src_addr, self.peer, &recv[..n], send).is_ok() {
                    match tun.poll_send(cx, send) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => {
                            log::debug!("TUN direct UDP reply to {}: {e}", self.peer);
                        }
                        Poll::Pending => return Poll::Ready(Some(send.as_slice().into())),
                    }
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }

    fn lookup_fake_ip(&self, remote: &SocketAddr, now: Instant) -> Option<IpAddr> {
        {
            let cache = self.fake_remotes.read().unwrap();
            if cache.is_empty() {
                return None;
            }
            let (&ip, ts) = cache.peek(remote)?;
            if now.saturating_duration_since(ts) < consts::FAKE_REMOTE_REFRESH_INTERVAL {
                return Some(ip);
            }
        }
        self.fake_remotes
            .write()
            .unwrap()
            .get_refresh(remote, now)
            .copied()
    }
}

/// Bounded, NIC-generation-aware Full-Cone `DIRECT` UDP session table keyed by `(peer, is_ipv4)`.
struct DirectTable {
    tun: Arc<Device>,
    connector: Connector,
    sessions: HashMap<DirectKey, DirectSession>,
    stalled: HashSet<DirectKey>,
}

impl DirectTable {
    fn new(tun: Arc<Device>, connector: Connector) -> Self {
        Self {
            tun,
            connector,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
        }
    }

    fn send_to(
        &mut self,
        cx: &mut Context,
        peer: SocketAddr,
        fake_dst: Option<SocketAddr>,
        remote: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let key = (peer, remote.is_ipv4());
        let current_gen = self.connector.generation();
        let poll_res = if let Some(session) = self
            .sessions
            .get_mut(&key)
            .filter(|s| s.generation == current_gen)
        {
            session.update_fake_mapping(remote, fake_dst);
            session.poll_send_to(cx, remote, payload)
        } else {
            if self.sessions.remove(&key).is_some() {
                self.stalled.remove(&key);
            } else if self.sessions.len() >= consts::MAX_UDP_SESSIONS {
                self.evict_lru();
            }
            let mut session =
                DirectSession::bind(&self.connector, &self.tun, peer, remote.is_ipv4())?;
            session.update_fake_mapping(remote, fake_dst);
            let res = session.poll_send_to(cx, remote, payload);
            self.sessions.insert(key, session);
            res
        };

        match poll_res {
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

    fn flush_stalled(&mut self, cx: &mut Context) {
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
            session.poll_flush(cx).is_pending()
        });
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        let current_gen = self.connector.generation();
        self.sessions
            .retain(|_, s| s.generation == current_gen && s.is_active(now, idle));
        for session in self.sessions.values() {
            session.fake_remotes.write().unwrap().sweep(now, idle);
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

    fn take_tasks(&mut self) -> Vec<Task<()>> {
        self.stalled.clear();
        self.sessions.drain().map(|(_, s)| s.reply_task).collect()
    }
}

type DecisionKey = (SocketAddr, bool);

struct ResolvingTarget {
    target: Target,
    first_pkt: Vec<u8>,
    packets: VecDeque<(FlowKey, Bytes)>,
    generation: u32,
    task: Task<Route>,
}

/// TUN UDP relay handling `:53` DNS queries, `PROXY` flows, and Full-Cone `DIRECT` sockets.
pub(super) struct Relay {
    tun: Arc<Device>,
    router: Arc<Router>,
    connector: Connector,
    decisions_gen: u32,
    dns_tasks: Vec<Task<()>>,
    proxy: Option<SessionTable<TunDownstream, ProxyKey>>,
    direct: DirectTable,
    resolving: HashMap<DecisionKey, ResolvingTarget>,
    decisions: TimedCache<DecisionKey, (Target, Route)>,
}

impl Relay {
    pub(super) fn new(
        tun: Arc<Device>,
        router: Arc<Router>,
        proxy_dialer: Option<Dialer>,
        connector: Connector,
    ) -> Self {
        let proxy = proxy_dialer.map(|dialer| {
            let downstream = Arc::new(TunDownstream {
                tun: Arc::downgrade(&tun),
            });
            SessionTable::new(dialer, downstream)
        });
        let decisions_gen = connector.generation();
        let direct = DirectTable::new(Arc::clone(&tun), connector.clone());

        Self {
            tun,
            router,
            connector,
            decisions_gen,
            dns_tasks: Vec::new(),
            proxy,
            direct,
            resolving: HashMap::new(),
            decisions: TimedCache::new(consts::MAX_UDP_SESSIONS),
        }
    }

    fn sync_generation(&mut self) -> u32 {
        let current = self.connector.generation();
        if current != self.decisions_gen {
            self.decisions.clear();
            self.decisions_gen = current;
        }
        current
    }

    pub(super) fn ingest(&mut self, cx: &mut Context, dgram: Datagram<'_>) {
        if dgram.dst.port() == 53 {
            self.spawn_dns(dgram);
            return;
        }

        let current_gen = self.sync_generation();
        let flow = dgram.flow();
        let pending = match self.router.plan_udp(flow) {
            RoutePlan::Ready(route) => {
                self.dispatch(cx, flow, &route, dgram.payload, Some(dgram.raw));
                return;
            }
            RoutePlan::Pending(pending) => pending,
        };

        let key = (flow.dst, flow.src.is_ipv4());
        if let Some((target, route)) =
            self.decisions
                .get_ttl(&key, Instant::now(), consts::TUN_UDP_ROUTE_TTL)
            && *target == pending.target
        {
            let route = route.clone();
            self.dispatch(cx, flow, &route, dgram.payload, Some(dgram.raw));
            return;
        }

        if let Some(entry) = self.resolving.get_mut(&key) {
            if entry.target == pending.target {
                if entry.packets.len() < consts::MAX_RESOLVING_FLOWS {
                    entry
                        .packets
                        .push_back((flow, Bytes::copy_from_slice(dgram.payload)));
                }
                return;
            }
            self.resolving.remove(&key);
        }

        if self.resolving.len() >= consts::MAX_RESOLVING_FLOWS {
            return;
        }
        let target = pending.target.clone();
        let mut packets = VecDeque::with_capacity(4);
        packets.push_back((flow, Bytes::copy_from_slice(dgram.payload)));
        let first_pkt = dgram.raw[..dgram.raw.len().min(128)].to_vec();
        let router = Arc::clone(&self.router);
        let task = awak::spawn(async move { router.resolve_pending(pending).await });

        self.resolving.insert(
            key,
            ResolvingTarget {
                target,
                first_pkt,
                packets,
                generation: current_gen,
                task,
            },
        );
    }

    pub(super) fn step(&mut self, cx: &mut Context) {
        let current_gen = self.sync_generation();
        if let Some(proxy) = &mut self.proxy {
            proxy.flush_stalled(cx);
        }
        self.direct.flush_stalled(cx);

        if self.resolving.is_empty() {
            return;
        }
        let mut finished = Vec::new();
        for (&key, entry) in &mut self.resolving {
            if let Poll::Ready(route) = Pin::new(&mut entry.task).poll(cx) {
                finished.push((key, route));
            }
        }
        for (key, route) in finished {
            let Some(entry) = self.resolving.remove(&key) else {
                continue;
            };
            if let Route::Direct { remote, .. } = &route
                && remote.is_ipv6()
                && !remote.ip().is_loopback()
                && !self.router.ipv6_enabled()
            {
                continue;
            }
            if entry.generation == current_gen && !matches!(route, Route::Unresolved) {
                self.decisions.insert(key, (entry.target, route.clone()));
            }
            match &route {
                Route::Drop | Route::Unresolved => {}
                Route::Reject => self.send_icmp(cx, &entry.first_pkt),
                Route::Proxy(_) | Route::Direct { .. } => {
                    for (flow, pkt) in entry.packets {
                        self.dispatch(cx, flow, &route, &pkt, None);
                    }
                }
            }
        }
    }

    pub(super) fn sweep(&mut self, now: Instant, idle: Duration) {
        self.sync_generation();
        self.dns_tasks.retain(|t| !t.is_finished());
        if let Some(proxy) = &mut self.proxy {
            proxy.sweep(now, idle);
        }
        self.direct.sweep(now, idle);
        self.decisions.sweep(now, consts::TUN_UDP_ROUTE_TTL);
    }

    pub(super) async fn shutdown(&mut self) {
        let proxy_tasks = self
            .proxy
            .as_mut()
            .map(SessionTable::take_tasks)
            .unwrap_or_default();
        let direct_tasks = self.direct.take_tasks();
        let dns_tasks = std::mem::take(&mut self.dns_tasks);
        let resolving_tasks: Vec<_> = self
            .resolving
            .drain()
            .map(|(_, entry)| entry.task)
            .collect();
        self.decisions.clear();

        join_all(proxy_tasks.into_iter().map(Task::cancel)).await;
        join_all(direct_tasks.into_iter().map(Task::cancel)).await;
        join_all(dns_tasks.into_iter().map(Task::cancel)).await;
        join_all(resolving_tasks.into_iter().map(Task::cancel)).await;
    }

    fn dispatch(
        &mut self,
        cx: &mut Context,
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
                    let _ = proxy.send_to(cx, key, &target.addr, payload);
                }
            }
            Route::Direct { remote, fake_dst } => {
                let _ = self
                    .direct
                    .send_to(cx, flow.src, *fake_dst, *remote, payload);
            }
        }
    }

    fn send_icmp(&self, cx: &mut Context, orig_pkt: &[u8]) {
        let mut pkt = Vec::with_capacity(128);
        if encode_icmp_unreachable(orig_pkt, &mut pkt) {
            let _ = self.tun.poll_send(cx, &pkt);
        }
    }

    fn spawn_dns(&mut self, dgram: Datagram<'_>) {
        if self.dns_tasks.len() >= consts::MAX_INFLIGHT_DNS {
            self.dns_tasks.retain(|t| !t.is_finished());
            if self.dns_tasks.len() >= consts::MAX_INFLIGHT_DNS {
                return;
            }
        }
        let flow = dgram.flow();
        let query = dgram.payload.to_vec();
        let router = Arc::clone(&self.router);
        let tun = Arc::downgrade(&self.tun);
        self.dns_tasks.push(awak::spawn(async move {
            if let Some(resp) = router.exchange_dns(&query).await
                && let Some(tun) = tun.upgrade()
            {
                let mut out = Vec::with_capacity(64 + resp.len());
                if Datagram::encode(flow.dst, flow.src, &resp, &mut out).is_ok() {
                    let _ = tun.send(&out).await;
                }
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_cache_get_ttl_does_not_extend_write_timestamp() {
        let mut cache = TimedCache::new(4);
        cache.insert(1u32, "v1");
        let base = cache.entries.get(&1).unwrap().1;
        let ttl = Duration::from_secs(60);

        assert_eq!(
            cache.get_ttl(&1, base + Duration::from_secs(30), ttl),
            Some(&"v1")
        );
        // Even after a hit at +30s, strict write-TTL must expire at +61s.
        assert_eq!(cache.get_ttl(&1, base + Duration::from_secs(61), ttl), None);
    }
}
