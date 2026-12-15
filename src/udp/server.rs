use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use async_task::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::Bytes;

use super::{AtomicInstant, Codec, MAX_PAYLOAD, MAX_PENDING_PACKETS, RECV_SIZE, Sealer};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::bind_udp;
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const MAX_BATCH_PACKETS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SessionKey {
    Legacy(SocketAddr),
    Sip022(u64),
}

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening udp on {local_addr}");
    Relay::new(socket, key)?.await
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
/// Dropping `Session` cancels `_reply_task` automatically when the spawned task handle is dropped.
struct Session {
    upstream: Arc<UdpSocket>,
    peer: Arc<Mutex<SocketAddr>>,
    pending: VecDeque<(Bytes, Address)>,
    resolving: Option<ResolveFuture>,
    last_active: AtomicInstant,
    _reply_task: Task<()>,
}

impl Session {
    fn connect(
        sealer: Sealer,
        downstream: &Arc<UdpSocket>,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<Self> {
        let upstream = Arc::new(bind_udp((Ipv6Addr::UNSPECIFIED, 0).into())?);
        let last_active = AtomicInstant::new(now);
        let peer = Arc::new(Mutex::new(peer));
        let reply_peer = Arc::clone(&peer);
        let reply_task = {
            let upstream = Arc::clone(&upstream);
            let downstream = Arc::clone(downstream);
            let last_active = last_active.clone();

            awak::spawn(async move {
                let mut recv_buf = vec![0u8; RECV_SIZE];
                let mut send_buf = Vec::new();
                loop {
                    let (n, remote) = match upstream.recv_from(&mut recv_buf).await {
                        Ok((n, remote)) if n <= MAX_PAYLOAD => (n, remote),
                        Ok(_) => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                            ) =>
                        {
                            log::debug!("UDP upstream recv: {e}");
                            continue;
                        }
                        Err(e) => {
                            log::debug!("UDP upstream session ended: {e}");
                            break;
                        }
                    };

                    last_active.update(Instant::now());
                    let source =
                        Address::Socket(SocketAddr::new(remote.ip().to_canonical(), remote.port()));
                    if let Err(e) = sealer.seal(&source, &recv_buf[..n], &mut send_buf) {
                        log::debug!("UDP server seal reply: {e}");
                        continue;
                    }
                    let dst = *reply_peer.lock().unwrap();
                    if let Err(e) = downstream.send_to(&send_buf, dst).await {
                        log::debug!("UDP server reply to {dst}: {e}");
                    }
                }
            })
        };

        Ok(Self {
            upstream,
            peer,
            pending: VecDeque::new(),
            resolving: None,
            last_active,
            _reply_task: reply_task,
        })
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Self {
            upstream,
            pending,
            resolving,
            ..
        } = self;

        while let Some((payload, target)) = pending.front() {
            match target {
                Address::Socket(addr) => {
                    let dst = dual_stack_addr(*addr);
                    if let Err(e) = ready!(upstream.poll_send_to(cx, payload, dst)) {
                        log::debug!("UDP upstream send to {dst}: {e}");
                    }
                    pending.pop_front();
                }
                Address::Domain(host, _) => {
                    let fut = resolving.get_or_insert_with(|| resolve_addr(target.clone()));
                    match ready!(fut.as_mut().poll(cx)) {
                        Ok(resolved_addr) => {
                            *resolving = None;
                            let ip = resolved_addr.ip();
                            let resolved = host.clone();
                            for (_, addr) in pending.iter_mut() {
                                if let Address::Domain(h, port) = addr
                                    && *h == resolved
                                {
                                    *addr = Address::Socket(SocketAddr::new(ip, *port));
                                }
                            }
                        }
                        Err(e) => {
                            *resolving = None;
                            let failed = host.clone();
                            log::debug!("UDP resolve {failed} failed: {e}");
                            pending.retain(
                                |(_, addr)| !matches!(addr, Address::Domain(h, _) if *h == failed),
                            );
                        }
                    }
                }
            }
        }
        Poll::Ready(())
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
        target: Address,
    ) -> Poll<io::Result<()>> {
        let target = match target {
            Address::Domain(host, port) => match host.parse::<IpAddr>() {
                Ok(ip) => Address::Socket(SocketAddr::new(ip, port)),
                Err(_) => Address::Domain(host, port),
            },
            socket => socket,
        };

        if self.poll_flush(cx).is_pending() {
            if self.pending.len() >= MAX_PENDING_PACKETS {
                log::debug!("UDP server send queue full, dropping packet to {target}");
            } else {
                self.pending
                    .push_back((Bytes::copy_from_slice(payload), target));
            }
            return Poll::Pending;
        }

        let addr = match target {
            Address::Socket(addr) => addr,
            domain @ Address::Domain(..) => {
                let mut fut = resolve_addr(domain.clone());
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(addr)) => addr,
                    Poll::Ready(Err(e)) => {
                        log::debug!("UDP resolve {domain} failed: {e}");
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => {
                        self.resolving = Some(fut);
                        self.pending
                            .push_back((Bytes::copy_from_slice(payload), domain));
                        return Poll::Pending;
                    }
                }
            }
        };

        let dst = dual_stack_addr(addr);
        match self.upstream.poll_send_to(cx, payload, dst) {
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                self.pending
                    .push_back((Bytes::copy_from_slice(payload), Address::Socket(addr)));
                Poll::Pending
            }
        }
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

/// Poll-driven Full-Cone UDP relay reusing one upstream socket per client session.
struct Relay {
    socket: Arc<UdpSocket>,
    codec: Codec,
    sessions: HashMap<SessionKey, Session>,
    stalled: HashSet<SessionKey>,
    recv_buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket),
            codec: Codec::new(key)?,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
            recv_buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        })
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self.socket.poll_recv_from(cx, &mut self.recv_buf)? {
                Poll::Ready(v) => {
                    budget -= 1;
                    if let Err(e) = self.poll_send_to(cx, v) {
                        log::debug!("UDP packet from {} dropped: {e}", v.1);
                    }
                }
                Poll::Pending => break,
            }
        }
        Ok(budget == 0)
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        (n, peer): (usize, SocketAddr),
    ) -> io::Result<()> {
        let now = Instant::now();
        let (target, session_id, payload) = self.codec.open(&mut self.recv_buf[..n], now)?;

        let key = match &self.codec {
            Codec::Legacy(_) => SessionKey::Legacy(peer),
            Codec::Sip022(_) => SessionKey::Sip022(session_id),
        };
        let session = match self.sessions.entry(key) {
            Entry::Occupied(occupied) => {
                let session = occupied.into_mut();
                if matches!(key, SessionKey::Sip022(_)) {
                    *session.peer.lock().unwrap() = peer;
                }
                session
            }
            Entry::Vacant(vacant) => {
                let sealer = self.codec.sealer(session_id)?;
                vacant.insert(Session::connect(sealer, &self.socket, peer, now)?)
            }
        };
        session.last_active.update(now);

        match session.poll_send_to(cx, payload, target) {
            Poll::Ready(res) => res,
            Poll::Pending => {
                self.stalled.insert(key);
                Ok(())
            }
        }
    }

    fn poll_stalled(&mut self, cx: &mut Context<'_>) {
        if self.stalled.is_empty() {
            return;
        }
        self.stalled.retain(|key| {
            self.sessions
                .get_mut(key)
                .is_some_and(|session| session.poll_flush(cx).is_pending())
        });
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
        if !self.stalled.is_empty() {
            self.stalled.retain(|key| self.sessions.contains_key(key));
        }
        self.codec.sweep_idle(now, idle);
    }
}

impl Future for Relay {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        this.poll_stalled(cx);
        if this.poll_recv(cx)? {
            cx.waker().wake_by_ref();
        }

        while this.ticks.poll_tick(cx).is_ready() {
            this.sweep_idle(Instant::now(), IDLE_TIMEOUT);
        }

        Poll::Pending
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

            let stale = Session::connect(
                relay.codec.sealer(0).unwrap(),
                &relay.socket,
                stale_peer,
                t0,
            )
            .unwrap();
            let active = Session::connect(
                relay.codec.sealer(0).unwrap(),
                &relay.socket,
                active_peer,
                t1,
            )
            .unwrap();

            relay.sessions.insert(stale_key, stale);
            relay.sessions.insert(active_key, active);
            relay.sweep_idle(t1, Duration::from_secs(5));

            assert!(!relay.sessions.contains_key(&stale_key));
            assert!(relay.sessions.contains_key(&active_key));
            assert_eq!(relay.sessions.len(), 1);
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
            let relay_task = awak::spawn(relay);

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
            let relay_task = awak::spawn(relay);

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
            let relay_task = awak::spawn(relay);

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
            let mut session = Session::connect(
                relay.codec.sealer(0).unwrap(),
                &relay.socket,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            for seq in 0..MAX_PENDING_PACKETS as u16 {
                session.pending.push_back((
                    Bytes::copy_from_slice(&seq.to_be_bytes()),
                    Address::Socket(target_addr),
                ));
            }
            relay.sessions.insert(session_key, session);
            relay.stalled.insert(session_key);

            let relay_task = awak::spawn(relay);

            let mut wire = Vec::new();
            legacy::seal(
                &key,
                &Address::Socket(target_addr),
                &(MAX_PENDING_PACKETS as u16).to_be_bytes(),
                &mut wire,
            )
            .unwrap();
            client.send_to(&wire, server_addr).await.unwrap();

            let mut buf = [0u8; 64];
            for expected in 0..=MAX_PENDING_PACKETS as u16 {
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

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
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
            let domain = Address::Domain("slow.test".to_owned(), target_addr.port());
            let session_key = SessionKey::Legacy(client_addr);
            let mut session = Session::connect(
                relay.codec.sealer(0).unwrap(),
                &relay.socket,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            session.resolving = Some(Box::pin(gate.clone()));
            session
                .pending
                .push_back((Bytes::copy_from_slice(&0u16.to_be_bytes()), domain.clone()));
            relay.sessions.insert(session_key, session);
            relay.stalled.insert(session_key);

            let relay_task = awak::spawn(relay);

            let mut wire = Vec::new();
            for seq in 1..=(MAX_PENDING_PACKETS as u16 + 5) {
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
            for expected in 0..MAX_PENDING_PACKETS as u16 {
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
            let mut session = Session::connect(
                relay.codec.sealer(0).unwrap(),
                &relay.socket,
                client_addr,
                Instant::now(),
            )
            .unwrap();
            session.resolving = Some(Box::pin(gate.clone()));
            session
                .pending
                .push_back((Bytes::from_static(b"bad-1"), dead_domain.clone()));
            relay.sessions.insert(session_key, session);
            relay.stalled.insert(session_key);

            let relay_task = awak::spawn(relay);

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
}
