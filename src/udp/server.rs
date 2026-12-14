use std::collections::HashMap;
use std::future::Future;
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

use super::{Codec, MAX_PAYLOAD, RECV_SIZE};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, open_udp_upstream};
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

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

    fn active(&self, now: Instant, idle: Duration) -> bool {
        let last_active = match self {
            Self::Resolving { created_at, .. } => *created_at,
            Self::Ready { last_active, .. } => last_active.get(),
        };
        now.saturating_duration_since(last_active) < idle
    }
}

/// Poll-driven inbound UDP relay that drains ready client datagrams in batches, resolves uncached
/// domains asynchronously without head-of-line blocking, and spawns per-session reply tasks.
struct Relay {
    socket: Arc<UdpSocket>,
    codec: Codec,
    sessions: HashMap<FlowKey, Session>,
    resolving: FuturesUnordered<ResolveFuture>,
    buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket),
            codec: Codec::new(key)?,
            sessions: HashMap::new(),
            resolving: FuturesUnordered::new(),
            buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        })
    }

    fn connect(&self, key: &FlowKey, target: SocketAddr) -> io::Result<Session> {
        let sealer = self.codec.sealer(key.session_id)?;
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
                self.sessions.insert(key, session);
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
        let (target, session_id, payload) = self.codec.open(&self.buf[..n], now)?;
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
            self.sessions.insert(key, session);
            return Ok(());
        }

        self.sessions.insert(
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

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
        self.codec.sweep_idle(now, idle);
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
    use crate::udp::legacy;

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
            relay.sessions.insert(stale_key.clone(), stale);
            relay.sessions.insert(active_key.clone(), active);
            relay.sweep_idle(t1, Duration::from_secs(5));

            assert!(!relay.sessions.contains_key(&stale_key));
            assert!(relay.sessions.contains_key(&active_key));
            assert_eq!(relay.sessions.len(), 1);
        });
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
