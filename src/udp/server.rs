use std::collections::{HashMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::net::UdpSocket;
use awak::time::{Interval, interval, timeout};
use bytes::Bytes;

use super::sip022::Sip022;
use super::{IDLE_TIMEOUT, MAX_PAYLOAD, PacketWindow, RECV_SIZE, legacy, random_session_id};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, open_udp_upstream};
use crate::resolver::resolve;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);
const SWEEP_INTERVAL: Duration = Duration::from_secs(3);
const MAX_SESSIONS: usize = 2048;
const MAX_SESSION_PENDING: usize = 64;
const MAX_BATCH_PACKETS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    peer: SocketAddr,
    target: Address,
    session_id: u64,
}

struct UpstreamReply<'a> {
    peer: SocketAddr,
    session_id: u64,
    source: SocketAddr,
    payload: &'a [u8],
}

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening udp on {local_addr}");
    Relay::new(socket, key)?.run().await
}

struct Sip022State {
    server_session_id: u64,
    next_packet_id: u64,
    window: PacketWindow,
    last_active: Instant,
}

impl Sip022State {
    fn new(now: Instant) -> Self {
        Self {
            server_session_id: random_session_id(),
            next_packet_id: 1,
            window: PacketWindow::new(),
            last_active: now,
        }
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active) < idle
    }
}

enum Protocol {
    Legacy(Key),
    Sip022 {
        codec: Sip022,
        sessions: HashMap<u64, Sip022State>,
    },
}

impl Protocol {
    fn new(key: Key) -> io::Result<Self> {
        match Sip022::from_key(&key)? {
            Some(codec) => Ok(Self::Sip022 {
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
            Self::Sip022 { codec, sessions } => {
                let req = codec.open_client(packet)?;
                let accepted = match sessions.get_mut(&req.client_session_id) {
                    Some(state) => {
                        let ok = state.window.validate(req.packet_id);
                        if ok {
                            state.last_active = now;
                        }
                        ok
                    }
                    None => {
                        let mut state = Sip022State::new(now);
                        let ok = state.window.validate(req.packet_id);
                        if ok {
                            if sessions.len() >= MAX_SESSIONS
                                && let Some(&oldest_id) = sessions
                                    .iter()
                                    .min_by_key(|(_, s)| s.last_active)
                                    .map(|(id, _)| id)
                            {
                                sessions.remove(&oldest_id);
                            }
                            sessions.insert(req.client_session_id, state);
                        }
                        ok
                    }
                };
                if !accepted {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "replayed 2022 udp packet: session {:x}, packet id {}",
                            req.client_session_id, req.packet_id
                        ),
                    ));
                }
                Ok((req.target, req.client_session_id, req.payload))
            }
        }
    }

    fn seal_reply(
        &mut self,
        client_session_id: u64,
        source: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> io::Result<Bytes> {
        let source = Address::Socket(source);
        match self {
            Self::Legacy(key) => legacy::seal(key, &source, payload),
            Self::Sip022 { codec, sessions } => {
                let state = sessions
                    .entry(client_session_id)
                    .or_insert_with(|| Sip022State::new(now));
                state.last_active = now;
                let packet_id = state.next_packet_id;
                state.next_packet_id = packet_id.wrapping_add(1);
                codec.seal_server(
                    state.server_session_id,
                    packet_id,
                    client_session_id,
                    &source,
                    payload,
                )
            }
        }
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        if let Self::Sip022 { sessions, .. } = self {
            sessions.retain(|_, state| state.active(now, idle));
        }
    }
}

/// Connected upstream UDP socket with bounded outbound backlog and activity tracking.
struct Session {
    key: FlowKey,
    target_addr: SocketAddr,
    socket: UdpSocket,
    pending: VecDeque<Bytes>,
    last_active: Instant,
}

impl Session {
    fn touch(&mut self, now: Instant) {
        self.last_active = now;
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active) < idle
    }

    fn poll_recv(&self, buf: &mut [u8], cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            match ready!(self.socket.poll_recv(cx, buf)) {
                Ok(n) if n <= MAX_PAYLOAD => return Poll::Ready(Ok(n)),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    log::debug!("UDP upstream recv: {e}");
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn send(&mut self, payload: Bytes, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.poll_send_one(&payload, cx) {
                Poll::Ready(res) => return Poll::Ready(res),
                Poll::Pending => {
                    self.pending.push_back(payload);
                    return Poll::Pending;
                }
            }
        }

        if self.pending.len() < MAX_SESSION_PENDING {
            self.pending.push_back(payload);
        }
        self.poll_flush(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(payload) = self.pending.front() {
            ready!(self.poll_send_one(payload, cx))?;
            self.pending.pop_front();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_send_one(&self, payload: &[u8], cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match ready!(self.socket.poll_send(cx, payload)) {
            Ok(_) => Poll::Ready(Ok(())),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("UDP upstream send: {e}");
                Poll::Ready(Ok(()))
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

/// Lock-free upstream UDP session table isolating per-socket backpressure and idle eviction.
struct SessionTable {
    routes: HashMap<FlowKey, u64>,
    sessions: HashMap<u64, Session>,
    stalled: HashSet<u64>,
    order: VecDeque<u64>,
    next_id: u64,
    buf: Vec<u8>,
}

impl SessionTable {
    fn new() -> Self {
        Self {
            routes: HashMap::new(),
            sessions: HashMap::new(),
            stalled: HashSet::new(),
            order: VecDeque::new(),
            next_id: 0,
            buf: vec![0; RECV_SIZE],
        }
    }

    fn route(&self, key: &FlowKey) -> Option<u64> {
        self.routes.get(key).copied()
    }

    fn remove(&mut self, id: u64) {
        if let Some(session) = self.sessions.remove(&id) {
            self.routes.remove(&session.key);
        }
        self.stalled.remove(&id);
        self.order.retain(|&queued| queued != id);
    }

    fn dispatch(&mut self, id: u64, payload: Bytes, now: Instant, cx: &mut Context<'_>) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        session.touch(now);
        match session.send(payload, cx) {
            Poll::Ready(Ok(())) => {
                self.stalled.remove(&id);
            }
            Poll::Pending => {
                self.stalled.insert(id);
            }
            Poll::Ready(Err(e)) => {
                log::debug!("UDP upstream send: {e}");
                self.remove(id);
            }
        }
    }

    fn send(
        &mut self,
        key: FlowKey,
        target_addr: SocketAddr,
        payload: Bytes,
        now: Instant,
        cx: &mut Context<'_>,
    ) {
        if let Some(id) = self.route(&key) {
            self.dispatch(id, payload, now, cx);
            return;
        }

        if self.sessions.len() >= MAX_SESSIONS
            && let Some(&oldest_id) = self
                .sessions
                .iter()
                .min_by_key(|(_, session)| session.last_active)
                .map(|(id, _)| id)
        {
            self.remove(oldest_id);
        }

        let socket = match open_udp_upstream(target_addr) {
            Ok(socket) => socket,
            Err(e) => {
                log::debug!("UDP upstream socket: {e}");
                return;
            }
        };

        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        self.routes.insert(key.clone(), id);
        self.order.push_back(id);
        self.sessions.insert(
            id,
            Session {
                key,
                target_addr,
                socket,
                pending: VecDeque::new(),
                last_active: now,
            },
        );
        self.dispatch(id, payload, now, cx);
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) {
        if self.stalled.is_empty() {
            return;
        }

        let mut failed = Vec::new();
        let sessions = &mut self.sessions;
        self.stalled.retain(
            |&id| match sessions.get_mut(&id).map(|s| s.poll_flush(cx)) {
                Some(Poll::Pending) => true,
                Some(Poll::Ready(Ok(()))) | None => false,
                Some(Poll::Ready(Err(e))) => {
                    log::debug!("UDP upstream send: {e}");
                    failed.push(id);
                    false
                }
            },
        );
        for id in failed {
            self.remove(id);
        }
    }

    fn poll_reply(&mut self, now: Instant, cx: &mut Context<'_>) -> Option<UpstreamReply<'_>> {
        let mut idle = 0;

        while idle < self.order.len() {
            let Some(id) = self.order.pop_front() else {
                break;
            };
            let Some(session) = self.sessions.get_mut(&id) else {
                continue;
            };

            match session.poll_recv(&mut self.buf, cx) {
                Poll::Ready(Ok(n)) => {
                    let peer = session.key.peer;
                    let session_id = session.key.session_id;
                    let source = session.target_addr;
                    session.touch(now);
                    self.order.push_back(id);
                    return Some(UpstreamReply {
                        peer,
                        session_id,
                        source,
                        payload: &self.buf[..n],
                    });
                }
                Poll::Pending => {
                    self.order.push_back(id);
                    idle += 1;
                }
                Poll::Ready(Err(e)) => {
                    log::debug!("UDP upstream session ended: {e}");
                    self.remove(id);
                }
            }
        }

        None
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        let routes = &mut self.routes;
        let stalled = &mut self.stalled;
        self.sessions.retain(|&id, session| {
            let keep = session.active(now, idle);
            if !keep {
                routes.remove(&session.key);
                stalled.remove(&id);
            }
            keep
        });
        self.order.retain(|id| self.sessions.contains_key(id));
    }
}

/// Single-task bidirectional UDP relay owning listener socket, protocol handler, and session table.
struct Relay {
    socket: UdpSocket,
    protocol: Protocol,
    sessions: SessionTable,
    buf: Vec<u8>,
    pending_reply: Option<(SocketAddr, Bytes)>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket,
            protocol: Protocol::new(key)?,
            sessions: SessionTable::new(),
            buf: vec![0; RECV_SIZE],
            pending_reply: None,
            ticks: interval(SWEEP_INTERVAL),
        })
    }

    fn send(&mut self, peer: SocketAddr, payload: Bytes, cx: &mut Context<'_>) -> Poll<()> {
        debug_assert!(self.pending_reply.is_none());
        if self.poll_send_one(peer, &payload, cx).is_pending() {
            self.pending_reply = Some((peer, payload));
            return Poll::Pending;
        }
        Poll::Ready(())
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some((peer, payload)) = &self.pending_reply {
            ready!(self.poll_send_one(*peer, payload, cx));
            self.pending_reply = None;
        }
        Poll::Ready(())
    }

    fn poll_send_one(&self, peer: SocketAddr, payload: &[u8], cx: &mut Context<'_>) -> Poll<()> {
        if let Err(e) = ready!(self.socket.poll_send_to(cx, payload, peer)) {
            log::debug!("UDP server reply to {peer}: {e}");
        }
        Poll::Ready(())
    }

    async fn run(mut self) -> io::Result<()> {
        let mut resolved = None;
        loop {
            let (key, payload) = poll_fn(|cx| self.poll_step(&mut resolved, cx)).await;
            if let Address::Domain(ref host, port) = key.target {
                match timeout(RESOLVE_TIMEOUT, resolve(host)).await {
                    Ok(Ok(ip)) => {
                        resolved = Some((key, SocketAddr::new(ip, port), payload));
                    }
                    Ok(Err(e)) => log::debug!("UDP resolve {} failed: {e}", key.target),
                    Err(_) => log::debug!("UDP resolve {} timeout", key.target),
                }
            }
        }
    }

    fn poll_step(
        &mut self,
        resolved: &mut Option<(FlowKey, SocketAddr, Bytes)>,
        cx: &mut Context<'_>,
    ) -> Poll<(FlowKey, Bytes)> {
        if let Some((key, target_addr, payload)) = resolved.take() {
            self.sessions
                .send(key, target_addr, payload, Instant::now(), cx);
        }

        self.sessions.poll_flush(cx);
        let (need_resolve, recv_exhausted) = self.poll_inbound(cx);
        let reply_exhausted = self.poll_outbound(cx);
        self.poll_sweep(cx);

        if let Some(req) = need_resolve {
            return Poll::Ready(req);
        }
        if recv_exhausted || reply_exhausted {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn poll_inbound(&mut self, cx: &mut Context<'_>) -> (Option<(FlowKey, Bytes)>, bool) {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self.socket.poll_recv_from(cx, &mut self.buf) {
                Poll::Ready(Ok((n, peer))) => {
                    budget -= 1;
                    let now = Instant::now();
                    let (target, session_id, payload) =
                        match self.protocol.open_request(&self.buf[..n], now) {
                            Ok(decoded) => decoded,
                            Err(e) => {
                                log::debug!("UDP packet from {peer} dropped: {e}");
                                continue;
                            }
                        };

                    let key = FlowKey {
                        peer,
                        target,
                        session_id,
                    };
                    if let Some(id) = self.sessions.route(&key) {
                        self.sessions.dispatch(id, payload, now, cx);
                        continue;
                    }

                    match key.target {
                        Address::Socket(target_addr) => {
                            self.sessions.send(key, target_addr, payload, now, cx);
                        }
                        Address::Domain(_, _) => return (Some((key, payload)), false),
                    }
                }
                Poll::Ready(Err(e)) => {
                    budget -= 1;
                    log::debug!("UDP server recv: {e}");
                }
                Poll::Pending => break,
            }
        }
        (None, budget == 0)
    }

    fn poll_outbound(&mut self, cx: &mut Context<'_>) -> bool {
        let now = Instant::now();
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 && self.poll_flush(cx).is_ready() {
            let Some(reply) = self.sessions.poll_reply(now, cx) else {
                break;
            };
            budget -= 1;
            let peer = reply.peer;
            let sealed =
                match self
                    .protocol
                    .seal_reply(reply.session_id, reply.source, reply.payload, now)
                {
                    Ok(packet) => packet,
                    Err(e) => {
                        log::debug!("UDP server seal reply to {peer}: {e}");
                        continue;
                    }
                };
            if self.send(peer, sealed, cx).is_pending() {
                break;
            }
        }
        budget == 0
    }

    fn poll_sweep(&mut self, cx: &mut Context<'_>) {
        while self.ticks.poll_tick(cx).is_ready() {
            let now = Instant::now();
            self.sessions.sweep_idle(now, IDLE_TIMEOUT);
            self.protocol.sweep_idle(now, IDLE_TIMEOUT);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::task::Waker;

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
        let mut table = SessionTable::new();
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let mut cx = Context::from_waker(Waker::noop());
        let stale_key = flow_key(1);
        let active_key = flow_key(2);
        let now = Instant::now();
        let old = now - Duration::from_secs(10);

        table.send(
            stale_key.clone(),
            target,
            Bytes::from_static(b"a"),
            old,
            &mut cx,
        );
        table.send(
            active_key.clone(),
            target,
            Bytes::from_static(b"b"),
            old,
            &mut cx,
        );

        let active_id = table.route(&active_key).unwrap();
        table.sessions.get_mut(&active_id).unwrap().touch(now);

        table.sweep_idle(now, Duration::from_secs(5));

        assert!(table.route(&stale_key).is_none());
        assert_eq!(table.route(&active_key), Some(active_id));
        assert_eq!(table.sessions.len(), 1);
    }

    #[test]
    fn sip022_replay_window_survives_sweep_and_replays_do_not_refresh_idle_timer() {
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
        let t0 = Instant::now() - Duration::from_secs(10);
        let t1 = Instant::now();

        assert!(protocol.open_request(&pkt, t0).is_ok());
        // Replaying at a later timestamp must fail without refreshing `last_active`.
        assert!(protocol.open_request(&pkt, t1).is_err());

        // Insert an expired session and sweep with a 20s idle window: 42 stays, 99 is evicted.
        if let Protocol::Sip022 { sessions, .. } = &mut protocol {
            assert_eq!(sessions[&42].last_active, t0);
            sessions.insert(99, Sip022State::new(t1 - Duration::from_secs(600)));
        }
        protocol.sweep_idle(t1, Duration::from_secs(20));
        if let Protocol::Sip022 { sessions, .. } = &protocol {
            assert!(!sessions.contains_key(&99));
        }
        assert!(protocol.open_request(&pkt, t1).is_err());

        // Sweeping with a 5s idle window evicts session 42 because the replay did not keep it alive.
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
