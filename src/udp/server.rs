use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_task::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::Bytes;
use futures_util::Stream;
use futures_util::stream::FuturesUnordered;

use super::sip022::Sip022;
use super::{MAX_PAYLOAD, PacketWindow, RECV_SIZE, legacy, random_session_id};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, open_udp_upstream};
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const MAX_SESSIONS: usize = 2048;
const MAX_BATCH_PACKETS: usize = 64;
const MAX_PENDING_PACKETS: usize = 64;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

type ResolveFuture = Pin<Box<dyn Future<Output = (FlowKey, io::Result<SocketAddr>)> + Send>>;

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening udp on {local_addr}");
    Relay::new(socket, key)?.await
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    peer: SocketAddr,
    target: Address,
    session_id: u64,
}

/// Lock-free monotonic timestamp shared between `Relay` and per-session reply tasks.
#[derive(Clone)]
struct AtomicInstant(Arc<AtomicU64>);

impl AtomicInstant {
    fn new(now: Instant) -> Self {
        Self(Arc::new(AtomicU64::new(Self::encode(now))))
    }

    fn update(&self, now: Instant) {
        self.0.store(Self::encode(now), Ordering::Relaxed);
    }

    fn get(&self) -> Instant {
        *EPOCH + Duration::from_millis(self.0.load(Ordering::Relaxed))
    }

    fn encode(now: Instant) -> u64 {
        let base = *EPOCH;
        now.saturating_duration_since(base).as_millis() as u64
    }
}

fn evict_oldest<K, V, O>(map: &mut HashMap<K, V>, key_fn: impl Fn(&V) -> O)
where
    K: Clone + Eq + Hash,
    O: Ord,
{
    if map.len() >= MAX_SESSIONS
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| key_fn(v))
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
}

struct Sip022Session {
    client_session_id: u64,
    server_session_id: u64,
    next_packet_id: AtomicU64,
}

impl Sip022Session {
    fn new(client_session_id: u64) -> Self {
        Self {
            client_session_id,
            server_session_id: random_session_id(),
            next_packet_id: AtomicU64::new(1),
        }
    }

    fn next_packet_id(&self) -> u64 {
        self.next_packet_id.fetch_add(1, Ordering::Relaxed)
    }
}

struct Sip022Entry {
    session: Arc<Sip022Session>,
    window: PacketWindow,
    last_active: Instant,
}

impl Sip022Entry {
    fn new(client_session_id: u64, window: PacketWindow, now: Instant) -> Self {
        Self {
            session: Arc::new(Sip022Session::new(client_session_id)),
            window,
            last_active: now,
        }
    }

    fn in_use(&self) -> bool {
        Arc::strong_count(&self.session) > 1
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        self.in_use() || now.saturating_duration_since(self.last_active) < idle
    }
}

/// Per-session outbound packet sealer owned exclusively by that session's reply task.
enum Sealer {
    Legacy(Key),
    Sip022 {
        codec: Sip022,
        session: Arc<Sip022Session>,
    },
}

impl Sealer {
    fn seal(&mut self, source: &Address, payload: &[u8]) -> io::Result<Bytes> {
        match self {
            Self::Legacy(key) => legacy::seal(key, source, payload),
            Self::Sip022 { codec, session } => codec.seal_server(
                session.server_session_id,
                session.next_packet_id(),
                session.client_session_id,
                source,
                payload,
            ),
        }
    }
}

enum Protocol {
    Legacy(Key),
    Sip022 {
        key: Key,
        codec: Sip022,
        sessions: HashMap<u64, Sip022Entry>,
    },
}

impl Protocol {
    fn new(key: Key) -> io::Result<Self> {
        match Sip022::from_key(&key)? {
            Some(codec) => Ok(Self::Sip022 {
                key,
                codec,
                sessions: HashMap::new(),
            }),
            None => Ok(Self::Legacy(key)),
        }
    }

    fn open_request(&mut self, packet: &[u8], now: Instant) -> io::Result<(Address, u64, Bytes)> {
        match self {
            Self::Legacy(key) => {
                let (target, payload) = legacy::open(key, packet)?;
                Ok((target, 0, payload))
            }
            Self::Sip022 {
                codec, sessions, ..
            } => {
                let req = codec.open_client(packet)?;
                if let Some(entry) = sessions.get_mut(&req.client_session_id) {
                    if !entry.window.validate(req.packet_id) {
                        return Err(replay_error(req.client_session_id, req.packet_id));
                    }
                    entry.last_active = now;
                } else {
                    let mut window = PacketWindow::new();
                    if !window.validate(req.packet_id) {
                        return Err(replay_error(req.client_session_id, req.packet_id));
                    }
                    evict_oldest(sessions, |e| (e.in_use(), e.last_active));
                    sessions.insert(
                        req.client_session_id,
                        Sip022Entry::new(req.client_session_id, window, now),
                    );
                }
                Ok((req.target, req.client_session_id, req.payload))
            }
        }
    }

    fn sealer(&self, client_session_id: u64) -> io::Result<Sealer> {
        match self {
            Self::Legacy(key) => Ok(Sealer::Legacy(key.clone())),
            Self::Sip022 { key, sessions, .. } => {
                let entry = sessions
                    .get(&client_session_id)
                    .ok_or_else(|| io::Error::other("missing SIP022 session"))?;
                Ok(Sealer::Sip022 {
                    codec: Sip022::new(key.method(), key.as_bytes())?,
                    session: Arc::clone(&entry.session),
                })
            }
        }
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        if let Self::Sip022 { sessions, .. } = self {
            sessions.retain(|_, entry| entry.active(now, idle));
        }
    }
}

fn replay_error(session_id: u64, packet_id: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("replayed 2022 udp packet: session {session_id:x}, packet id {packet_id}"),
    )
}

/// Per-flow session state owned by `Relay`.
/// Dropping `Ready` cancels `_reply_task` automatically when the spawned task handle is dropped.
enum Session {
    Resolving {
        pending: Vec<Bytes>,
        created_at: Instant,
    },
    Ready {
        socket: Arc<UdpSocket>,
        last_active: AtomicInstant,
        _reply_task: Task<()>,
    },
}

impl Session {
    fn poll_send(&mut self, cx: &mut Context<'_>, payload: Bytes, now: Instant) -> io::Result<()> {
        match self {
            Self::Ready {
                socket,
                last_active,
                ..
            } => {
                last_active.update(now);
                match socket.poll_send(cx, &payload) {
                    Poll::Ready(Ok(_)) | Poll::Pending => Ok(()),
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                        log::debug!("UDP upstream send: {e}");
                        Ok(())
                    }
                    Poll::Ready(Err(e)) => Err(e),
                }
            }
            Self::Resolving { pending, .. } => {
                if pending.len() < MAX_PENDING_PACKETS {
                    pending.push(payload);
                }
                Ok(())
            }
        }
    }

    fn last_active(&self) -> Instant {
        match self {
            Self::Resolving { created_at, .. } => *created_at,
            Self::Ready { last_active, .. } => last_active.get(),
        }
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active()) < idle
    }
}

/// Poll-driven inbound UDP relay that drains ready client datagrams in batches, resolves uncached
/// domains asynchronously without head-of-line blocking, and spawns per-session reply tasks.
struct Relay {
    socket: Arc<UdpSocket>,
    protocol: Protocol,
    sessions: HashMap<FlowKey, Session>,
    resolving: FuturesUnordered<ResolveFuture>,
    buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket),
            protocol: Protocol::new(key)?,
            sessions: HashMap::new(),
            resolving: FuturesUnordered::new(),
            buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        })
    }

    fn connect(&self, key: &FlowKey, target: SocketAddr) -> io::Result<Session> {
        let mut sealer = self.protocol.sealer(key.session_id)?;
        let socket = Arc::new(open_udp_upstream(target)?);
        let last_active = AtomicInstant::new(Instant::now());
        let reply_task = {
            let upstream = Arc::clone(&socket);
            let downstream = Arc::clone(&self.socket);
            let last_active = last_active.clone();
            let peer = key.peer;
            let source = Address::Socket(target);

            awak::spawn(async move {
                let mut buf = vec![0u8; RECV_SIZE];
                loop {
                    let n = match upstream.recv(&mut buf).await {
                        Ok(n) if n <= MAX_PAYLOAD => n,
                        Ok(_) => continue,
                        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                            log::debug!("UDP upstream recv: {e}");
                            continue;
                        }
                        Err(e) => {
                            log::debug!("UDP upstream session ended: {e}");
                            break;
                        }
                    };

                    last_active.update(Instant::now());
                    let sealed = match sealer.seal(&source, &buf[..n]) {
                        Ok(packet) => packet,
                        Err(e) => {
                            log::debug!("UDP server seal reply to {peer}: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = downstream.send_to(&sealed, peer).await {
                        log::debug!("UDP server reply to {peer}: {e}");
                    }
                }
            })
        };

        Ok(Session::Ready {
            socket,
            last_active,
            _reply_task: reply_task,
        })
    }

    fn poll_resolving(&mut self, cx: &mut Context) {
        if self.resolving.is_empty() {
            return;
        }

        let now = Instant::now();
        while let Poll::Ready(Some((key, res))) = Pin::new(&mut self.resolving).poll_next(cx) {
            let Some(Session::Resolving { pending, .. }) = self.sessions.remove(&key) else {
                continue;
            };

            let target_addr = match res {
                Ok(addr) => addr,
                Err(e) => {
                    log::debug!("UDP resolve {} failed: {e}", key.target);
                    continue;
                }
            };

            let mut session = match self.connect(&key, target_addr) {
                Ok(session) => session,
                Err(e) => {
                    log::debug!("UDP upstream socket: {e}");
                    continue;
                }
            };

            let mut send_err = None;
            for payload in pending {
                if let Err(e) = session.poll_send(cx, payload, now) {
                    send_err = Some(e);
                    break;
                }
            }
            if let Some(e) = send_err {
                log::debug!("UDP upstream send: {e}");
            } else {
                self.insert_session(key, session);
            }
        }
    }

    fn poll_recv(&mut self, cx: &mut Context) -> io::Result<bool> {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self.socket.poll_recv_from(cx, &mut self.buf)? {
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

    fn poll_send_to(&mut self, cx: &mut Context, (n, peer): (usize, SocketAddr)) -> io::Result<()> {
        let now = Instant::now();
        let (target, session_id, payload) = self.protocol.open_request(&self.buf[..n], now)?;
        let key = FlowKey {
            peer,
            target,
            session_id,
        };

        if let Some(session) = self.sessions.get_mut(&key) {
            if let Err(e) = session.poll_send(cx, payload, now) {
                self.sessions.remove(&key);
                return Err(e);
            }
            return Ok(());
        }

        if let Address::Socket(target_addr) = key.target {
            let mut session = self.connect(&key, target_addr)?;
            session.poll_send(cx, payload, now)?;
            self.insert_session(key, session);
            return Ok(());
        }

        if self.resolving.len() >= MAX_SESSIONS {
            return Err(io::Error::other("too many pending DNS resolves"));
        }

        self.insert_session(
            key.clone(),
            Session::Resolving {
                pending: vec![payload],
                created_at: now,
            },
        );

        self.resolving.push(Box::pin(async move {
            let res = key.target.resolve().await;
            (key, res)
        }));
        Ok(())
    }

    fn insert_session(&mut self, key: FlowKey, session: Session) {
        evict_oldest(&mut self.sessions, Session::last_active);
        self.sessions.insert(key, session);
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
        self.protocol.sweep_idle(now, idle);
    }
}

impl Future for Relay {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if this.poll_recv(cx)? {
            cx.waker().wake_by_ref();
        }
        this.poll_resolving(cx);

        while this.ticks.poll_tick(cx).is_ready() {
            this.sweep_idle(Instant::now(), IDLE_TIMEOUT);
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use awak::time::{delay_for, timeout};

    use super::*;
    use crate::cipher::Method;

    fn flow_key(port: u16) -> FlowKey {
        FlowKey {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 10_000 + port)),
            target: Address::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))),
            session_id: port as u64 + 1,
        }
    }

    #[test]
    fn session_table_evicts_only_idle_peers() {
        awak::block_on(async {
            let t1 = Instant::now() + Duration::from_secs(10);
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key).unwrap();
            let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));

            let stale_key = flow_key(1);
            let active_key = flow_key(2);

            let stale = relay.connect(&stale_key, target).unwrap();
            let active = relay.connect(&active_key, target).unwrap();
            if let Session::Ready { last_active, .. } = &active {
                last_active.update(t1);
            }
            relay.insert_session(stale_key.clone(), stale);
            relay.insert_session(active_key.clone(), active);
            relay.sweep_idle(t1, Duration::from_secs(5));

            assert!(!relay.sessions.contains_key(&stale_key));
            assert!(relay.sessions.contains_key(&active_key));
            assert_eq!(relay.sessions.len(), 1);
        });
    }

    #[test]
    fn sip022_replay_window_survives_sweep_and_replays_do_not_refresh_idle_timer() {
        let t0 = *EPOCH + Duration::from_secs(10);
        let t1 = t0 + Duration::from_secs(10);
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let mut protocol = Protocol::new(key).unwrap();
        let mut client_codec = Sip022::new(
            Method::Blake3Aes128Gcm,
            &[
                0x70, 0x23, 0xa0, 0x8f, 0x95, 0xe7, 0x6e, 0x40, 0x28, 0x18, 0xa8, 0x5a, 0x4f, 0xfa,
                0x81, 0xa8,
            ],
        )
        .unwrap();

        let target = Address::from_host_port("127.0.0.1", 8080).unwrap();
        let pkt = client_codec.seal_client(42, 1, &target, b"ping").unwrap();

        assert!(protocol.open_request(&pkt, t0).is_ok());
        // Replaying at a later timestamp must fail without refreshing activity.
        assert!(protocol.open_request(&pkt, t1).is_err());

        if let Protocol::Sip022 { sessions, .. } = &mut protocol {
            assert_eq!(sessions[&42].last_active, t0);
            sessions.insert(99, Sip022Entry::new(99, PacketWindow::new(), *EPOCH));
        }

        // Sweep with a 15s idle window: 42 (idle 10s) stays, 99 (idle 20s) is evicted.
        protocol.sweep_idle(t1, Duration::from_secs(15));
        if let Protocol::Sip022 { sessions, .. } = &protocol {
            assert!(!sessions.contains_key(&99));
            assert!(sessions.contains_key(&42));
        }
        assert!(protocol.open_request(&pkt, t1).is_err());

        // While a live Sealer holds Arc<Sip022Session>, sweep must not evict session 42.
        let sealer = protocol.sealer(42).unwrap();
        protocol.sweep_idle(t1, Duration::from_secs(5));
        if let Protocol::Sip022 { sessions, .. } = &protocol {
            assert!(sessions.contains_key(&42));
        }

        // Once all flows release the sealer, sweeping with a 5s window evicts session 42.
        drop(sealer);
        protocol.sweep_idle(t1, Duration::from_secs(5));
        if let Protocol::Sip022 { sessions, .. } = &protocol {
            assert!(!sessions.contains_key(&42));
        }
    }

    #[test]
    fn domain_burst_uses_single_session_and_preserves_fifo_order() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let upstream = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let relay = Relay::new(server_sock, key.clone()).unwrap();
            let relay_task = awak::spawn(relay);

            let target = Address::Domain("127.0.0.1".to_owned(), upstream_port);
            for msg in [b"pkt-1".as_slice(), b"pkt-2", b"pkt-3"] {
                let wire = legacy::seal(&key, &target, msg).unwrap();
                client.send_to(&wire, server_addr).await.unwrap();
            }

            let mut buf = [0u8; 32];
            let mut src = None;
            for expected in [b"pkt-1".as_slice(), b"pkt-2", b"pkt-3"] {
                let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], expected);
                match src {
                    None => src = Some(peer),
                    Some(prev) => assert_eq!(peer, prev),
                }
            }
            drop(relay_task);
        });
    }

    #[test]
    fn slow_domain_resolution_does_not_block_ip_sessions_and_flushes_burst_in_order() {
        awak::block_on(async {
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let domain_upstream =
                UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let domain_target_addr = domain_upstream.local_addr().unwrap();
            let ip_upstream = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let ip_target_addr = ip_upstream.local_addr().unwrap();

            let domain_client =
                UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let domain_peer = domain_client.local_addr().unwrap();
            let ip_client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();

            // Pre-seed a slow (150ms) in-flight domain resolution with `pkt-1`.
            let slow_target = Address::Domain("slow.example".to_owned(), domain_target_addr.port());
            let slow_key = FlowKey {
                peer: domain_peer,
                target: slow_target.clone(),
                session_id: 0,
            };
            relay.sessions.insert(
                slow_key.clone(),
                Session::Resolving {
                    pending: vec![Bytes::from_static(b"pkt-1")],
                    created_at: Instant::now(),
                },
            );
            relay.resolving.push(Box::pin(async move {
                delay_for(Duration::from_millis(150)).await;
                (slow_key, Ok(domain_target_addr))
            }));

            let relay_task = awak::spawn(relay);

            // Queue pkt-2 and pkt-3 onto the still-resolving domain flow.
            for msg in [b"pkt-2".as_slice(), b"pkt-3"] {
                let wire = legacy::seal(&key, &slow_target, msg).unwrap();
                domain_client.send_to(&wire, server_addr).await.unwrap();
            }

            // Concurrent IP session must round-trip well before the 150ms DNS delay completes.
            let ip_wire = legacy::seal(&key, &Address::Socket(ip_target_addr), b"fast-ip").unwrap();
            ip_client.send_to(&ip_wire, server_addr).await.unwrap();

            let mut buf = [0u8; 128];
            let (n, ip_src) = timeout(Duration::from_millis(60), ip_upstream.recv_from(&mut buf))
                .await
                .expect("IP session blocked behind slow DNS")
                .unwrap();
            assert_eq!(&buf[..n], b"fast-ip");
            ip_upstream.send_to(b"fast-pong", ip_src).await.unwrap();

            let (n, _) = timeout(Duration::from_millis(60), ip_client.recv_from(&mut buf))
                .await
                .expect("IP reply blocked behind slow DNS")
                .unwrap();
            let (_, reply) = legacy::open(&key, &buf[..n]).unwrap();
            assert_eq!(&reply[..], b"fast-pong");

            // Once the 150ms resolve finishes, pkt-1..3 arrive in FIFO order from a single port.
            let mut src = None;
            for expected in [b"pkt-1".as_slice(), b"pkt-2", b"pkt-3"] {
                let (n, peer) =
                    timeout(Duration::from_secs(1), domain_upstream.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], expected);
                match src {
                    None => src = Some(peer),
                    Some(prev) => assert_eq!(peer, prev),
                }
            }
            drop(relay_task);
        });
    }
}
