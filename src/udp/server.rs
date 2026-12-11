use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use awak::net::UdpSocket;
use awak::time::{Delay, delay_for, timeout};
use bytes::Bytes;
use futures_util::future::{Either, select};

use super::sip022::Sip022;
use super::{MAX_PAYLOAD, PacketWindow, RECV_SIZE, legacy, random_session_id};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, open_udp_upstream};
use crate::resolver::resolve;
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_SESSIONS: usize = 2048;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening udp on {local_addr}");
    Relay::new(socket, key)?.run().await
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    peer: SocketAddr,
    target: Address,
    session_id: u64,
}

/// Lock-free monotonic timestamp stored inline as millisecond offset from `EPOCH`.
struct AtomicInstant(AtomicU64);

impl AtomicInstant {
    fn new(now: Instant) -> Self {
        Self(AtomicU64::new(Self::encode(now)))
    }

    fn update(&self, now: Instant) {
        self.0.store(Self::encode(now), Ordering::Relaxed);
    }

    fn get(&self) -> Instant {
        *EPOCH + Duration::from_millis(self.0.load(Ordering::Relaxed))
    }

    fn within(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.get()) < idle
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
    fn seal(&mut self, source: SocketAddr, payload: &[u8]) -> io::Result<Bytes> {
        let source = Address::Socket(source);
        match self {
            Self::Legacy(key) => legacy::seal(key, &source, payload),
            Self::Sip022 { codec, session } => codec.seal_server(
                session.server_session_id,
                session.next_packet_id(),
                session.client_session_id,
                &source,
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

struct Upstream {
    socket: UdpSocket,
    last_active: AtomicInstant,
}

impl Upstream {
    fn new(target: SocketAddr, now: Instant) -> io::Result<Self> {
        Ok(Self {
            socket: open_udp_upstream(target)?,
            last_active: AtomicInstant::new(now),
        })
    }

    fn touch(&self, now: Instant) {
        self.last_active.update(now);
    }
}

/// Connected upstream UDP socket paired with its dedicated reply-forwarding task.
/// Dropping `Session` cancels `_reply_task` automatically when the spawned task handle is dropped.
struct Session {
    upstream: Arc<Upstream>,
    _reply_task: Box<dyn Future<Output = ()> + Send>,
}

impl Session {
    fn spawn(
        downstream: Arc<UdpSocket>,
        peer: SocketAddr,
        target: SocketAddr,
        sealer: Sealer,
        now: Instant,
    ) -> io::Result<Self> {
        let upstream = Arc::new(Upstream::new(target, now)?);
        let reply_task = Box::new(awak::spawn(forward_replies(
            Arc::clone(&upstream),
            downstream,
            peer,
            target,
            sealer,
        )));
        Ok(Self {
            upstream,
            _reply_task: reply_task,
        })
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        self.upstream.last_active.within(now, idle)
    }
}

async fn forward_replies(
    upstream: Arc<Upstream>,
    downstream: Arc<UdpSocket>,
    peer: SocketAddr,
    source: SocketAddr,
    mut sealer: Sealer,
) {
    let mut buf = vec![0u8; RECV_SIZE];
    loop {
        let n = match upstream.socket.recv(&mut buf).await {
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

        upstream.touch(Instant::now());
        let sealed = match sealer.seal(source, &buf[..n]) {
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
}

async fn resolve_target(target: &Address) -> io::Result<SocketAddr> {
    match target {
        Address::Socket(addr) => Ok(*addr),
        Address::Domain(host, port) => {
            let ip = timeout(RESOLVE_TIMEOUT, resolve(host))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, format!("resolve {target} timeout"))
                })??;
            Ok(SocketAddr::new(ip, *port))
        }
    }
}

/// Inbound UDP relay that decodes client packets, dispatches them directly to upstream sockets,
/// and delegates reply encryption/forwarding to per-session async tasks.
struct Relay {
    socket: Arc<UdpSocket>,
    protocol: Protocol,
    sessions: HashMap<FlowKey, Session>,
    buf: Vec<u8>,
    sweep: Delay,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket),
            protocol: Protocol::new(key)?,
            sessions: HashMap::new(),
            buf: vec![0; RECV_SIZE],
            sweep: delay_for(CHECK_INTERVAL),
        })
    }

    async fn run(mut self) -> io::Result<()> {
        loop {
            let Some(received) = ({
                let recv = pin!(self.socket.recv_from(&mut self.buf));
                match select(recv, &mut self.sweep).await {
                    Either::Left((res, _)) => Some(res),
                    Either::Right(((), _)) => None,
                }
            }) else {
                let now = Instant::now();
                self.sweep_idle(now, IDLE_TIMEOUT);
                self.sweep.reset(now + CHECK_INTERVAL);
                continue;
            };

            let now = Instant::now();
            if now >= self.sweep.deadline() {
                self.sweep_idle(now, IDLE_TIMEOUT);
                self.sweep.reset(now + CHECK_INTERVAL);
            }

            match received {
                Ok((n, peer)) => {
                    if let Err(e) = self.handle_packet(peer, n, now).await {
                        log::debug!("UDP packet from {peer} dropped: {e}");
                    }
                }
                Err(e) => log::debug!("UDP server recv: {e}"),
            }
        }
    }

    async fn handle_packet(
        &mut self,
        peer: SocketAddr,
        len: usize,
        now: Instant,
    ) -> io::Result<()> {
        let (target, session_id, payload) = self.protocol.open_request(&self.buf[..len], now)?;
        let key = FlowKey {
            peer,
            target,
            session_id,
        };

        let upstream = if let Some(session) = self.sessions.get(&key) {
            session.upstream.touch(now);
            Arc::clone(&session.upstream)
        } else {
            let target_addr = resolve_target(&key.target).await?;
            let sealer = self.protocol.sealer(session_id)?;
            self.insert_session(key.clone(), target_addr, sealer, now)?
        };

        match upstream.socket.send(&payload).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("UDP upstream send: {e}");
                Ok(())
            }
            Err(e) => {
                self.sessions.remove(&key);
                Err(e)
            }
        }
    }

    fn insert_session(
        &mut self,
        key: FlowKey,
        target: SocketAddr,
        sealer: Sealer,
        now: Instant,
    ) -> io::Result<Arc<Upstream>> {
        evict_oldest(&mut self.sessions, |s| s.upstream.last_active.get());
        let session = Session::spawn(Arc::clone(&self.socket), key.peer, target, sealer, now)?;
        let upstream = Arc::clone(&session.upstream);
        self.sessions.insert(key, session);
        Ok(upstream)
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
        self.protocol.sweep_idle(now, idle);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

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
            let t0 = *EPOCH + Duration::from_secs(1);
            let t1 = t0 + Duration::from_secs(10);
            let server_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let key = Key::new(Method::Aes128Gcm, "password").unwrap();
            let mut relay = Relay::new(server_sock, key.clone()).unwrap();
            let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));

            let stale_key = flow_key(1);
            let active_key = flow_key(2);

            relay
                .insert_session(stale_key.clone(), target, Sealer::Legacy(key.clone()), t0)
                .unwrap();
            relay
                .insert_session(active_key.clone(), target, Sealer::Legacy(key), t0)
                .unwrap();

            relay.sessions[&active_key].upstream.touch(t1);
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
            let relay_task = awak::spawn(relay.run());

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
}
