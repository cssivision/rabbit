use std::collections::{HashMap, HashSet, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::Bytes;
use futures_util::future::join_all;

use super::{AtomicInstant, Codec, Sealer, is_transient_recv_error, with_bufs};
use crate::addr::Address;
use crate::cipher::Key;
use crate::consts;
use crate::net::{bind_udp, canonical_addr};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SessionKey {
    Legacy(SocketAddr),
    Sip022(u64),
}

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening for UDP on {local_addr}");
    Relay::new(socket, key)?.run().await
}

type ResolveFuture = Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>>;

fn resolve_addr(addr: Address) -> ResolveFuture {
    Box::pin(async move { addr.resolve().await })
}

fn dual_stack_addr(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(v4) => SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())),
        SocketAddr::V6(_) => target,
    }
}

/// Per-client Full-Cone NAT session owning a single unconnected upstream UDP socket and reply task.
/// Dropping `Session` cancels `reply_task` automatically when the spawned task handle is dropped.
struct Session {
    upstream: Arc<UdpSocket>,
    peer: Arc<Mutex<SocketAddr>>,
    last_peer: SocketAddr,
    resolved: HostCache,
    pending: VecDeque<(Address, Bytes)>,
    resolving: Option<ResolveFuture>,
    last_active: AtomicInstant,
    reply_task: Task<()>,
}

/// Per-session bounded host-to-IP pinning table with LRU eviction.
struct HostCache {
    entries: HashMap<String, (IpAddr, u64)>,
    tick: u64,
    capacity: usize,
}

impl HostCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            tick: 0,
            capacity,
        }
    }

    fn get(&mut self, host: &str) -> Option<IpAddr> {
        let entry = self.entries.get_mut(host)?;
        self.tick = self.tick.wrapping_add(1);
        entry.1 = self.tick;
        Some(entry.0)
    }

    fn insert_if_absent(&mut self, host: &str, ip: IpAddr) {
        if self.capacity == 0 || self.entries.contains_key(host) {
            return;
        }
        if self.entries.len() >= self.capacity
            && let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, seq))| *seq)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&victim);
        }
        self.tick = self.tick.wrapping_add(1);
        self.entries.insert(host.to_owned(), (ip, self.tick));
    }
}

impl Session {
    fn bind(
        sealer: Sealer,
        downstream: &Arc<UdpSocket>,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<Self> {
        let upstream = Arc::new(bind_udp((Ipv6Addr::UNSPECIFIED, 0).into())?);
        let last_active = AtomicInstant::new(now);
        let shared_peer = Arc::new(Mutex::new(peer));
        let reply = Reply {
            upstream: Arc::clone(&upstream),
            sealer,
            downstream: Arc::clone(downstream),
            peer: Arc::clone(&shared_peer),
            last_active: last_active.clone(),
        };
        let reply_task = awak::spawn(async move {
            while let Some((dst, pkt)) = poll_fn(|cx| reply.poll_batch(cx)).await {
                if let Err(e) = reply.downstream.send_to(&pkt, dst).await {
                    log::debug!("UDP server reply to {dst}: {e}");
                }
            }
        });

        Ok(Self {
            upstream,
            peer: shared_peer,
            last_peer: peer,
            resolved: HostCache::new(consts::UDP_MAX_RESOLVED_HOSTS),
            pending: VecDeque::new(),
            resolving: None,
            last_active,
            reply_task,
        })
    }

    fn poll_flush(&mut self, cx: &mut Context) -> Poll<()> {
        let Self {
            upstream,
            resolved,
            pending,
            resolving,
            ..
        } = self;

        while let Some((target, payload)) = pending.front_mut() {
            if resolving.is_none()
                && let Address::Domain(host, port) = target
                && let Some(ip) = resolved.get(host.as_str())
            {
                *target = Address::Socket(SocketAddr::new(ip, *port));
            }

            let addr = match target {
                Address::Socket(addr) => *addr,
                Address::Domain(..) => {
                    let fut = resolving.get_or_insert_with(|| resolve_addr(target.clone()));
                    match ready!(fut.as_mut().poll(cx)) {
                        Ok(addr) => {
                            *resolving = None;
                            if let Address::Domain(host, _) = target {
                                resolved.insert_if_absent(host, addr.ip());
                            }
                            *target = Address::Socket(addr);
                            addr
                        }
                        Err(e) => {
                            *resolving = None;
                            if let Some((Address::Domain(failed, _), _)) = pending.pop_front() {
                                log::debug!("UDP resolve {failed} failed: {e}");
                                pending.retain(
                                    |(a, _)| !matches!(a, Address::Domain(h, _) if *h == failed),
                                );
                            }
                            continue;
                        }
                    }
                }
            };

            let dst = dual_stack_addr(addr);
            if let Err(e) = ready!(upstream.poll_send_to(cx, payload, dst)) {
                log::debug!("UDP upstream send to {dst}: {e}");
            }
            pending.pop_front();
        }
        Poll::Ready(())
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context,
        target: Address,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx).is_pending() {
            if self.pending.len() >= consts::UDP_MAX_PENDING_PACKETS {
                log::debug!("UDP server send queue full, dropping packet to {target}");
            } else {
                self.pending
                    .push_back((target, Bytes::copy_from_slice(payload)));
            }
            return Poll::Pending;
        }

        let fast_addr = match &target {
            Address::Socket(addr) => Some(*addr),
            Address::Domain(host, port) => self
                .resolved
                .get(host.as_str())
                .map(|ip| SocketAddr::new(ip, *port)),
        };
        if let Some(addr) = fast_addr {
            match self
                .upstream
                .poll_send_to(cx, payload, dual_stack_addr(addr))?
            {
                Poll::Ready(_) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    self.pending
                        .push_back((Address::Socket(addr), Bytes::copy_from_slice(payload)));
                    return Poll::Pending;
                }
            }
        }

        self.pending
            .push_back((target, Bytes::copy_from_slice(payload)));
        self.poll_flush(cx).map(Ok)
    }

    fn is_active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

struct Reply {
    upstream: Arc<UdpSocket>,
    sealer: Sealer,
    downstream: Arc<UdpSocket>,
    peer: Arc<Mutex<SocketAddr>>,
    last_active: AtomicInstant,
}

impl Reply {
    fn poll_batch(&self, cx: &mut Context) -> Poll<Option<(SocketAddr, Box<[u8]>)>> {
        with_bufs(|recv, send| {
            let mut touched = false;
            for _ in 0..consts::MAX_BATCH_PACKETS {
                let (n, remote) = match self.upstream.poll_recv_from(cx, recv) {
                    Poll::Ready(Ok((n, remote))) if n <= consts::UDP_MAX_PAYLOAD_LEN => (n, remote),
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(e)) if is_transient_recv_error(&e) => {
                        log::debug!("UDP upstream recv: {e}");
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        log::debug!("UDP upstream session ended: {e}");
                        return Poll::Ready(None);
                    }
                    Poll::Pending => return Poll::Pending,
                };

                if !touched {
                    touched = true;
                    self.last_active.update(Instant::now());
                }
                let source = Address::Socket(canonical_addr(remote));
                if let Err(e) = self.sealer.seal(&source, &recv[..n], send) {
                    log::debug!("UDP server seal reply: {e}");
                    continue;
                }
                let dst = *self.peer.lock().unwrap();
                match self.downstream.poll_send_to(cx, send, dst) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => {
                        log::debug!("UDP server reply to {dst}: {e}");
                    }
                    Poll::Pending => return Poll::Ready(Some((dst, send.as_slice().into()))),
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

/// Bounded Full-Cone NAT session table managing upstream sockets, stalled queues, and LRU eviction.
struct SessionTable {
    downstream: Arc<UdpSocket>,
    codec: Codec,
    sessions: HashMap<SessionKey, Session>,
    stalled: HashSet<SessionKey>,
}

impl SessionTable {
    fn new(downstream: Arc<UdpSocket>, codec: Codec) -> Self {
        Self {
            downstream,
            codec,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
        }
    }

    fn send_to(
        &mut self,
        cx: &mut Context,
        peer: SocketAddr,
        packet: &mut [u8],
        now: Instant,
    ) -> io::Result<()> {
        let (target, session_id, payload) = self.codec.open(packet, now)?;

        let key = match self.codec {
            Codec::Legacy(_) => SessionKey::Legacy(peer),
            Codec::Sip022(_) => SessionKey::Sip022(session_id),
        };
        let poll_res = if let Some(session) = self.sessions.get_mut(&key) {
            if matches!(key, SessionKey::Sip022(_)) && session.last_peer != peer {
                session.last_peer = peer;
                *session.peer.lock().unwrap() = peer;
            }
            session.last_active.update(now);
            session.poll_send_to(cx, target, payload)
        } else {
            let sealer = self.codec.sealer(session_id)?;
            if self.sessions.len() >= consts::UDP_MAX_SESSIONS {
                self.evict_lru();
            }
            let mut session = Session::bind(sealer, &self.downstream, peer, now)?;
            let res = session.poll_send_to(cx, target, payload);
            self.sessions.insert(key, session);
            res
        };

        match poll_res {
            Poll::Ready(res) => res,
            Poll::Pending => {
                self.stalled.insert(key);
                Ok(())
            }
        }
    }

    fn flush_stalled(&mut self, cx: &mut Context) {
        if self.stalled.is_empty() {
            return;
        }
        self.stalled.retain(|key| {
            self.sessions
                .get_mut(key)
                .is_some_and(|session| session.poll_flush(cx).is_pending())
        });
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        self.sessions
            .retain(|_, session| session.is_active(now, idle));
        if !self.stalled.is_empty() {
            self.stalled.retain(|key| self.sessions.contains_key(key));
        }
        self.codec.sweep(now, idle);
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

    async fn shutdown(&mut self) {
        self.stalled.clear();
        let tasks: Vec<_> = self.sessions.drain().map(|(_, s)| s.reply_task).collect();
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }
}

/// Poll-driven Full-Cone UDP relay reusing one upstream socket per client session.
struct Relay {
    sessions: SessionTable,
    recv_buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        let downstream = Arc::new(socket);
        let codec = Codec::new(key)?;
        Ok(Self {
            sessions: SessionTable::new(downstream, codec),
            recv_buf: vec![0; consts::RECV_BUF_SIZE],
            ticks: interval_at(
                Instant::now() + consts::CHECK_INTERVAL,
                consts::CHECK_INTERVAL,
            ),
        })
    }

    async fn run(mut self) -> io::Result<()> {
        let res = poll_fn(|cx| self.poll_step(cx)).await;
        self.sessions.shutdown().await;
        res
    }

    fn poll_step(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.sessions.flush_stalled(cx);
        let _ = self.poll_recv(cx)?;

        while self.ticks.poll_tick(cx).is_ready() {
            self.sessions
                .sweep(Instant::now(), consts::UDP_IDLE_TIMEOUT);
        }

        Poll::Pending
    }

    fn poll_recv(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut batch_now = None;
        for _ in 0..consts::MAX_BATCH_PACKETS {
            let (n, peer) = ready!(
                self.sessions
                    .downstream
                    .poll_recv_from(cx, &mut self.recv_buf)
            )?;
            let now = *batch_now.get_or_insert_with(Instant::now);
            if let Err(e) = self
                .sessions
                .send_to(cx, peer, &mut self.recv_buf[..n], now)
            {
                log::debug!("UDP packet from {peer} dropped: {e}");
            }
        }
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    use awak::time::timeout;

    use super::*;
    use crate::cipher::Method;
    use crate::udp::{legacy, sip022};

    const PSK16: &str = "cCOgj5XnbkAoGKhaT/qBqA==";

    #[test]
    fn session_table_evicts_only_idle_peers() {
        awak::block_on(async {
            let t0 = Instant::now();
            let t1 = t0 + Duration::from_secs(10);
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key).unwrap();

            let stale_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 10_001));
            let active_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 10_002));
            let stale_key = SessionKey::Legacy(stale_peer);
            let active_key = SessionKey::Legacy(active_peer);

            let stale = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                stale_peer,
                t0,
            )
            .unwrap();
            let active = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                active_peer,
                t1,
            )
            .unwrap();

            relay.sessions.sessions.insert(stale_key, stale);
            relay.sessions.sessions.insert(active_key, active);
            relay.sessions.sweep(t1, Duration::from_secs(5));

            assert!(!relay.sessions.sessions.contains_key(&stale_key));
            assert!(relay.sessions.sessions.contains_key(&active_key));
            assert_eq!(relay.sessions.sessions.len(), 1);
        });
    }

    #[test]
    fn domain_burst_shares_single_session_socket() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let upstream = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let relay = Relay::new(server_sock, key.clone()).unwrap();
            let relay_task = awak::spawn(relay.run());

            let expected: HashSet<&[u8]> = [b"pkt-1".as_slice(), b"pkt-2", b"pkt-3"]
                .into_iter()
                .collect();
            let target = Address::Domain("127.0.0.1".to_owned(), upstream_port);
            let mut wire = Vec::new();
            for &msg in &expected {
                legacy::seal(&key, &target, msg, &mut wire).unwrap();
                client.send_to(&wire, server_addr).await.unwrap();
            }

            let mut buf = [0u8; 32];
            let mut received = HashSet::new();
            let mut src = None;
            for _ in 0..expected.len() {
                let (n, peer) = timeout(Duration::from_secs(1), upstream.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                received.insert(buf[..n].to_vec());
                match src {
                    None => src = Some(peer),
                    Some(prev) => assert_eq!(peer, prev),
                }
            }
            let expected_vecs: HashSet<Vec<u8>> =
                expected.into_iter().map(|s| s.to_vec()).collect();
            assert_eq!(received, expected_vecs);
            drop(relay_task);
        });
    }

    #[test]
    fn full_cone_reuses_single_socket_across_targets_and_allows_unsolicited_inbound() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target_1 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_2 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let third_party = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let addr_1 = target_1.local_addr().unwrap();
            let addr_2 = target_2.local_addr().unwrap();
            let addr_3 = third_party.local_addr().unwrap();

            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

            let key = Key::new(Method::Blake3Aes128Gcm, PSK16).unwrap();
            let (sealer, mut opener) = sip022::client_pair(&key).unwrap();
            let relay = Relay::new(server_sock, key).unwrap();
            let relay_task = awak::spawn(relay.run());

            // Send to two distinct targets from the same client; both must observe the same NAT port.
            let mut wire = Vec::new();
            sealer
                .seal(&Address::Socket(addr_1), b"m1", &mut wire)
                .unwrap();
            client.send_to(&wire, server_addr).await.unwrap();
            sealer
                .seal(&Address::Socket(addr_2), b"m2", &mut wire)
                .unwrap();
            client.send_to(&wire, server_addr).await.unwrap();

            let mut buf = [0u8; 256];
            let (n1, mapped_1) = target_1.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n1], b"m1");
            let (n2, mapped_2) = target_2.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n2], b"m2");
            assert_eq!(mapped_1, mapped_2);

            // Full-Cone NAT: an unsolicited datagram from `third_party` to `mapped_1` reaches `client`.
            third_party.send_to(b"hole-punch", mapped_1).await.unwrap();
            let (nr, _) = timeout(Duration::from_secs(1), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (src, plain) = opener.open(&mut buf[..nr]).unwrap();
            assert_eq!(src, Address::Socket(addr_3));
            assert_eq!(plain, b"hole-punch");

            drop(relay_task);
        });
    }

    #[test]
    fn sip022_session_follows_client_source_change_and_keeps_single_upstream_socket() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_addr = target.local_addr().unwrap();
            let client_a = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_b = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_c = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

            let key = Key::new(Method::Blake3Aes128Gcm, PSK16).unwrap();
            let (sealer, mut opener) = sip022::client_pair(&key).unwrap();
            let relay = Relay::new(server_sock, key).unwrap();
            let relay_task = awak::spawn(relay.run());

            let target_addr = Address::Socket(target_addr);
            let mut pkt_a = Vec::new();
            let mut pkt_b = Vec::new();
            sealer.seal(&target_addr, b"from-a", &mut pkt_a).unwrap();
            sealer.seal(&target_addr, b"from-b", &mut pkt_b).unwrap();
            let mut buf = [0u8; 256];

            client_a.send_to(&pkt_a, server_addr).await.unwrap();
            let (n, mapped_a) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"from-a");

            // Same SIP022 session from a new client source port must reuse the NAT socket.
            client_b.send_to(&pkt_b, server_addr).await.unwrap();
            let (n, mapped_b) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"from-b");
            assert_eq!(mapped_b, mapped_a);

            target.send_to(b"reply-b", mapped_b).await.unwrap();
            let (n, _) = timeout(Duration::from_secs(1), client_b.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (src, plain) = opener.open(&mut buf[..n]).unwrap();
            assert_eq!(src, target_addr);
            assert_eq!(plain, b"reply-b");

            // The old client address must no longer receive replies.
            assert!(
                timeout(Duration::from_millis(100), client_a.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            // A replayed packet from another source must not move the reply destination.
            client_c.send_to(&pkt_b, server_addr).await.unwrap();
            target.send_to(b"reply-b-2", mapped_b).await.unwrap();
            let (n, _) = timeout(Duration::from_secs(1), client_b.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (_, plain) = opener.open(&mut buf[..n]).unwrap();
            assert_eq!(plain, b"reply-b-2");
            assert!(
                timeout(Duration::from_millis(100), client_c.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            drop(relay_task);
        });
    }

    #[test]
    fn stalled_session_flushes_pending_queue_in_fifo_order() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_addr = target.local_addr().unwrap();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_addr = client.local_addr().unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            let session_key = SessionKey::Legacy(client_addr);
            let mut session = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            for seq in 0..consts::UDP_MAX_PENDING_PACKETS as u16 {
                session.pending.push_back((
                    Address::Socket(target_addr),
                    Bytes::copy_from_slice(&seq.to_be_bytes()),
                ));
            }
            relay.sessions.sessions.insert(session_key, session);
            relay.sessions.stalled.insert(session_key);

            let relay_task = awak::spawn(relay.run());

            let mut wire = Vec::new();
            legacy::seal(
                &key,
                &Address::Socket(target_addr),
                &(consts::UDP_MAX_PENDING_PACKETS as u16).to_be_bytes(),
                &mut wire,
            )
            .unwrap();
            client.send_to(&wire, server_addr).await.unwrap();

            let mut buf = [0u8; 64];
            for expected in 0..=consts::UDP_MAX_PENDING_PACKETS as u16 {
                let (n, _) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], &expected.to_be_bytes());
            }

            drop(relay_task);
        });
    }

    #[derive(Default)]
    struct ResolveState {
        result: Option<io::Result<SocketAddr>>,
        waker: Option<std::task::Waker>,
    }

    #[derive(Clone, Default)]
    struct ManualResolve(Arc<Mutex<ResolveState>>);

    impl ManualResolve {
        fn complete(&self, result: io::Result<SocketAddr>) {
            let waker = {
                let mut state = self.0.lock().unwrap();
                state.result = Some(result);
                state.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    impl Future for ManualResolve {
        type Output = io::Result<SocketAddr>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
            let mut state = self.0.lock().unwrap();
            if let Some(res) = state.result.take() {
                Poll::Ready(res)
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    #[test]
    fn inflight_domain_resolve_coalesces_caps_at_64_and_flushes_fifo() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_addr = target.local_addr().unwrap();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_addr = client.local_addr().unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            let gate = ManualResolve::default();
            let domain = Address::Domain("127.0.0.1".to_owned(), target_addr.port());
            let session_key = SessionKey::Legacy(client_addr);
            let mut session = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            session.resolving = Some(Box::pin(gate.clone()));
            session
                .pending
                .push_back((domain.clone(), Bytes::copy_from_slice(&0u16.to_be_bytes())));
            relay.sessions.sessions.insert(session_key, session);
            relay.sessions.stalled.insert(session_key);

            let relay_task = awak::spawn(relay.run());

            let mut wire = Vec::new();
            for seq in 1..=(consts::UDP_MAX_PENDING_PACKETS as u16 + 5) {
                legacy::seal(&key, &domain, &seq.to_be_bytes(), &mut wire).unwrap();
                client.send_to(&wire, server_addr).await.unwrap();
            }

            let mut buf = [0u8; 64];
            assert!(
                timeout(Duration::from_millis(50), target.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            gate.complete(Ok(target_addr));

            let mut nat_peer = None;
            for expected in 0..consts::UDP_MAX_PENDING_PACKETS as u16 {
                let (n, peer) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], &expected.to_be_bytes());
                match nat_peer {
                    None => nat_peer = Some(peer),
                    Some(prev) => assert_eq!(peer, prev),
                }
            }
            assert!(
                timeout(Duration::from_millis(50), target.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            drop(relay_task);
        });
    }

    #[test]
    fn failed_domain_resolve_drops_same_host_batch_without_blocking_following_packets() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_addr = target.local_addr().unwrap();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_addr = client.local_addr().unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            let gate = ManualResolve::default();
            let dead_domain = Address::Domain("dead.test".to_owned(), target_addr.port());
            let session_key = SessionKey::Legacy(client_addr);
            let mut session = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            session.resolving = Some(Box::pin(gate.clone()));
            session
                .pending
                .push_back((dead_domain.clone(), Bytes::from_static(b"bad-1")));
            relay.sessions.sessions.insert(session_key, session);
            relay.sessions.stalled.insert(session_key);

            let relay_task = awak::spawn(relay.run());

            let mut wire = Vec::new();
            for bad in [b"bad-2".as_slice(), b"bad-3"] {
                legacy::seal(&key, &dead_domain, bad, &mut wire).unwrap();
                client.send_to(&wire, server_addr).await.unwrap();
            }
            legacy::seal(
                &key,
                &Address::Socket(target_addr),
                b"good-after",
                &mut wire,
            )
            .unwrap();
            client.send_to(&wire, server_addr).await.unwrap();

            let mut buf = [0u8; 64];
            assert!(
                timeout(Duration::from_millis(50), target.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            gate.complete(Err(io::Error::other("nxdomain")));

            let (n, _) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"good-after");

            drop(relay_task);
        });
    }

    #[test]
    fn session_pins_resolved_domain_ip_on_fast_path() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let target = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let target_addr = target.local_addr().unwrap();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let client_addr = client.local_addr().unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            // `pinned.invalid` would fail real DNS; after initial resolution completes via `gate`,
            // subsequent datagrams to different ports on the same host must hit `session.resolved`
            // directly on the zero-copy fast path without invoking `resolve_addr`.
            let gate = ManualResolve::default();
            let first = Address::Domain("pinned.invalid".to_owned(), target_addr.port());
            let session_key = SessionKey::Legacy(client_addr);
            let mut session = Session::bind(
                relay.sessions.codec.sealer(0).unwrap(),
                &relay.sessions.downstream,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            session.resolving = Some(Box::pin(gate.clone()));
            session
                .pending
                .push_back((first.clone(), Bytes::from_static(b"pkt-0")));
            relay.sessions.sessions.insert(session_key, session);
            relay.sessions.stalled.insert(session_key);

            let relay_task = awak::spawn(relay.run());
            gate.complete(Ok(target_addr));

            let mut buf = [0u8; 32];
            let (n, _) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"pkt-0");

            let mut wire = Vec::new();
            for msg in [b"pkt-1".as_slice(), b"pkt-2"] {
                legacy::seal(&key, &first, msg, &mut wire).unwrap();
                client.send_to(&wire, server_addr).await.unwrap();
                let (n, _) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], msg);
            }

            drop(relay_task);
        });
    }

    #[test]
    fn host_cache_evicts_least_recently_used_and_preserves_pinned_ip() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let ip3 = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

        let mut cache = HostCache::new(2);
        cache.insert_if_absent("a.example", ip1);
        cache.insert_if_absent("b.example", ip2);

        // Pinning must keep the first resolved IP without overwriting.
        cache.insert_if_absent("a.example", ip3);
        assert_eq!(cache.get("a.example"), Some(ip1));

        // `get("a.example")` refreshed its recency, so `b.example` is now the LRU victim.
        cache.insert_if_absent("c.example", ip3);
        assert_eq!(cache.get("b.example"), None);
        assert_eq!(cache.get("a.example"), Some(ip1));
        assert_eq!(cache.get("c.example"), Some(ip3));
    }

    #[test]
    fn relay_evicts_least_recently_active_session_without_dropping_replay_window() {
        awak::block_on(async {
            let t0 = Instant::now();
            let t1 = t0 + Duration::from_secs(5);
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let key = Key::new(Method::Blake3Aes128Gcm, PSK16).unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            let (sealer_1, _) = sip022::client_pair(&key).unwrap();
            let (sealer_2, _) = sip022::client_pair(&key).unwrap();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());
            let mut pkt1 = Vec::new();
            let mut pkt2 = Vec::new();
            sealer_1.seal(&target, b"1", &mut pkt1).unwrap();
            sealer_2.seal(&target, b"2", &mut pkt2).unwrap();

            let (_, sid1, _) = relay.sessions.codec.open(&mut pkt1.clone(), t0).unwrap();
            let (_, sid2, _) = relay.sessions.codec.open(&mut pkt2, t1).unwrap();
            let key1 = SessionKey::Sip022(sid1);
            let key2 = SessionKey::Sip022(sid2);
            let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 30_000));

            let s1 = Session::bind(
                relay.sessions.codec.sealer(sid1).unwrap(),
                &relay.sessions.downstream,
                peer,
                t0,
            )
            .unwrap();
            let s2 = Session::bind(
                relay.sessions.codec.sealer(sid2).unwrap(),
                &relay.sessions.downstream,
                peer,
                t1,
            )
            .unwrap();
            relay.sessions.sessions.insert(key1, s1);
            relay.sessions.sessions.insert(key2, s2);
            relay.sessions.stalled.insert(key1);

            relay.sessions.evict_lru();
            assert!(!relay.sessions.sessions.contains_key(&key1));
            assert!(!relay.sessions.stalled.contains(&key1));
            assert!(relay.sessions.sessions.contains_key(&key2));
            // Replay window in `sip022::Server` must still reject `pkt1`.
            assert!(relay.sessions.codec.open(&mut pkt1, t1).is_err());
        });
    }
}
