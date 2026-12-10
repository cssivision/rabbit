use std::collections::{HashMap, HashSet, VecDeque, hash_map::Entry};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::net::UdpSocket;
use awak::time::{Interval, interval, timeout};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, Stream as _};

use super::sip022::Sip022;
use super::{IDLE_TIMEOUT, MAX_PAYLOAD, PacketWindow, RECV_SIZE, legacy, random_session_id};
use crate::addr::Address;
use crate::cipher::Key;
use crate::config::{self, Addr};
use crate::net::{bind_udp, open_udp_upstream};
use crate::resolver::resolve;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);
const SWEEP_INTERVAL: Duration = Duration::from_secs(3);
const MAX_SESSIONS: usize = 2048;
const MAX_SESSION_PENDING: usize = 64;
const MAX_RESOLVING: usize = 256;

type FlowKey = (SocketAddr, Address, u64);
type ResolveFuture = Pin<Box<dyn Future<Output = (FlowKey, Bytes, io::Result<SocketAddr>)> + Send>>;

#[derive(Clone)]
pub(crate) struct Forwarder {
    local_addr: SocketAddr,
    key: Key,
}

impl Forwarder {
    pub(crate) fn from_config(cfg: &config::Server) -> io::Result<Self> {
        let local_addr = match &cfg.local_addr {
            Addr::Socket(addr) => *addr,
            Addr::Path(path) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("UDP transport cannot bind unix path {path:?}"),
                ));
            }
        };
        let key = Key::new(cfg.method, &cfg.password)?;
        Ok(Self { local_addr, key })
    }

    pub(crate) async fn serve(self) -> io::Result<()> {
        let socket = bind_udp(self.local_addr)?;
        log::info!("listening udp on {}", self.local_addr);
        Relay::new(socket, self.key)?.await
    }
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

struct PacketCodec {
    key: Key,
    sip022: Option<Sip022>,
}

impl PacketCodec {
    fn new(key: Key) -> io::Result<Self> {
        let sip022 = Sip022::from_key(&key)?;
        Ok(Self { key, sip022 })
    }

    fn open_request(
        &mut self,
        packet: &[u8],
        sip_sessions: &mut HashMap<u64, Sip022State>,
        now: Instant,
    ) -> io::Result<(Address, u64, Bytes)> {
        if let Some(sip) = &mut self.sip022 {
            let req = sip.open_client(packet)?;
            if sip_sessions.len() >= MAX_SESSIONS
                && !sip_sessions.contains_key(&req.client_session_id)
                && let Some(&oldest_id) = sip_sessions
                    .iter()
                    .min_by_key(|(_, state)| state.last_active)
                    .map(|(id, _)| id)
            {
                sip_sessions.remove(&oldest_id);
            }

            let state = sip_sessions
                .entry(req.client_session_id)
                .or_insert_with(|| Sip022State::new(now));
            state.last_active = now;
            if !state.window.validate(req.packet_id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "replayed 2022 udp packet: session {:x}, packet id {}",
                        req.client_session_id, req.packet_id
                    ),
                ));
            }
            Ok((req.target, req.client_session_id, req.payload))
        } else {
            let (target, payload) = legacy::open(&self.key, packet)?;
            Ok((target, 0, payload))
        }
    }

    fn seal_reply(
        &mut self,
        client_session_id: u64,
        target_addr: SocketAddr,
        payload: &[u8],
        sip_sessions: &mut HashMap<u64, Sip022State>,
        now: Instant,
    ) -> io::Result<Bytes> {
        let source = Address::Socket(target_addr);
        if let Some(sip) = &mut self.sip022 {
            let state = sip_sessions
                .entry(client_session_id)
                .or_insert_with(|| Sip022State::new(now));
            state.last_active = now;
            let packet_id = state.next_packet_id;
            state.next_packet_id = packet_id.wrapping_add(1);
            sip.seal_server(
                state.server_session_id,
                packet_id,
                client_session_id,
                &source,
                payload,
            )
        } else {
            legacy::seal(&self.key, &source, payload)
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

    fn poll_recv<'a>(&self, buf: &'a mut [u8], cx: &mut Context<'_>) -> Poll<io::Result<&'a [u8]>> {
        loop {
            match ready!(self.socket.poll_recv(cx, buf)) {
                Ok(n) if n <= MAX_PAYLOAD => return Poll::Ready(Ok(&buf[..n])),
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
    sip022: HashMap<u64, Sip022State>,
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
            sip022: HashMap::new(),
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

    fn send_existing(&mut self, id: u64, payload: Bytes, now: Instant, cx: &mut Context<'_>) {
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
            self.send_existing(id, payload, now, cx);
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
        let session = match self.sessions.entry(id) {
            Entry::Vacant(entry) => entry.insert(Session {
                key,
                target_addr,
                socket,
                pending: VecDeque::new(),
                last_active: now,
            }),
            Entry::Occupied(_) => unreachable!("fresh session id"),
        };

        match session.send(payload, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Pending => {
                self.stalled.insert(id);
            }
            Poll::Ready(Err(e)) => {
                log::debug!("UDP upstream send: {e}");
                self.remove(id);
            }
        }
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

    fn poll_replies(
        &mut self,
        codec: &mut PacketCodec,
        cx: &mut Context<'_>,
    ) -> io::Result<Option<(SocketAddr, Bytes)>> {
        let now = Instant::now();
        let mut idle = 0;

        while idle < self.order.len() {
            let Some(id) = self.order.pop_front() else {
                break;
            };
            let Some(session) = self.sessions.get_mut(&id) else {
                continue;
            };

            match session.poll_recv(&mut self.buf, cx) {
                Poll::Ready(Ok(payload)) => {
                    let peer = session.key.0;
                    let client_session_id = session.key.2;
                    let target_addr = session.target_addr;
                    session.touch(now);
                    let sealed = codec.seal_reply(
                        client_session_id,
                        target_addr,
                        payload,
                        &mut self.sip022,
                        now,
                    )?;
                    self.order.push_back(id);
                    return Ok(Some((peer, sealed)));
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

        Ok(None)
    }

    fn sweep_idle(&mut self, idle: Duration) {
        let now = Instant::now();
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
        self.sip022.retain(|_, state| state.active(now, idle));
    }
}

/// Single-task bidirectional UDP relay owning listener socket, packet codec, and session table.
struct Relay {
    socket: UdpSocket,
    codec: PacketCodec,
    sessions: SessionTable,
    resolving: FuturesUnordered<ResolveFuture>,
    buf: Vec<u8>,
    pending_reply: Option<(SocketAddr, Bytes)>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket,
            codec: PacketCodec::new(key)?,
            sessions: SessionTable::new(),
            resolving: FuturesUnordered::new(),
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
}

impl Future for Relay {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        // Retry any sessions whose upstream UDP socket previously stalled on send.
        this.sessions.poll_flush(cx);

        // Client UDP -> Upstream: decode inbound datagrams and dispatch without blocking.
        loop {
            match this.socket.poll_recv_from(cx, &mut this.buf) {
                Poll::Ready(Ok((n, peer))) => {
                    let now = Instant::now();
                    let (target, client_session_id, payload) = match this.codec.open_request(
                        &this.buf[..n],
                        &mut this.sessions.sip022,
                        now,
                    ) {
                        Ok(decoded) => decoded,
                        Err(e) => {
                            log::debug!("UDP packet from {peer} dropped: {e}");
                            continue;
                        }
                    };

                    let key: FlowKey = (peer, target, client_session_id);
                    if let Some(id) = this.sessions.route(&key) {
                        this.sessions.send_existing(id, payload, now, cx);
                        continue;
                    }

                    match &key.1 {
                        Address::Socket(target_addr) => {
                            let addr = *target_addr;
                            this.sessions.send(key, addr, payload, now, cx);
                        }
                        Address::Domain(host, port) => {
                            if this.resolving.len() < MAX_RESOLVING {
                                let host = host.clone();
                                let port = *port;
                                this.resolving.push(Box::pin(async move {
                                    let res = timeout(RESOLVE_TIMEOUT, resolve(&host))
                                        .await
                                        .map_err(io::Error::from)
                                        .and_then(|inner| inner)
                                        .map(|ip| SocketAddr::new(ip, port));
                                    (key, payload, res)
                                }));
                            }
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }

        // Complete any ready domain resolutions and dispatch their initial datagram.
        while !this.resolving.is_empty() {
            match Pin::new(&mut this.resolving).poll_next(cx) {
                Poll::Ready(Some((key, payload, Ok(target_addr)))) => {
                    this.sessions
                        .send(key, target_addr, payload, Instant::now(), cx);
                }
                Poll::Ready(Some((key, _, Err(e)))) => {
                    log::debug!("UDP resolve {} failed: {e}", key.1);
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }

        // Upstream -> Client UDP: round-robin ready replies across active sessions.
        while this.poll_flush(cx).is_ready() {
            match this.sessions.poll_replies(&mut this.codec, cx)? {
                Some((peer, packet)) => {
                    if this.send(peer, packet, cx).is_pending() {
                        break;
                    }
                }
                None => break,
            }
        }

        while this.ticks.poll_tick(cx).is_ready() {
            this.sessions.sweep_idle(IDLE_TIMEOUT);
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::task::Waker;

    use super::*;
    use crate::cipher::Method;

    fn flow_key(port: u16) -> FlowKey {
        (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 10_000 + port)),
            Address::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))),
            port as u64 + 1,
        )
    }

    #[test]
    fn session_table_evicts_only_idle_peers() {
        let mut table = SessionTable::new();
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let mut cx = Context::from_waker(Waker::noop());
        let stale_key = flow_key(1);
        let active_key = flow_key(2);
        let old = Instant::now() - Duration::from_secs(10);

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
        table
            .sessions
            .get_mut(&active_id)
            .unwrap()
            .touch(Instant::now());

        table.sweep_idle(Duration::from_secs(5));

        assert!(table.route(&stale_key).is_none());
        assert_eq!(table.route(&active_key), Some(active_id));
        assert_eq!(table.sessions.len(), 1);
    }

    #[test]
    fn sip022_replay_window_survives_sweep_of_stale_sessions() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let mut codec = PacketCodec::new(key).unwrap();
        let mut sip_sessions = HashMap::new();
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
        let now = Instant::now();

        assert!(codec.open_request(&pkt, &mut sip_sessions, now).is_ok());
        assert!(codec.open_request(&pkt, &mut sip_sessions, now).is_err());

        // Insert an expired session and sweep; fresh session 42 must remain protected.
        sip_sessions.insert(99, Sip022State::new(now - Duration::from_secs(600)));
        sip_sessions.retain(|_, s| s.active(now, Duration::from_secs(300)));

        assert!(!sip_sessions.contains_key(&99));
        assert!(codec.open_request(&pkt, &mut sip_sessions, now).is_err());
    }
}
