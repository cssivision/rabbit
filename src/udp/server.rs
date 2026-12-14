use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_task::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};

use super::{AtomicInstant, Codec, MAX_PAYLOAD, RECV_SIZE, Sealer};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, bind_udp_upstream};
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
        let upstream = Arc::new(bind_udp_upstream()?);
        let last_active = AtomicInstant::new(now);
        let peer = Arc::new(Mutex::new(peer));
        let reply_peer = Arc::clone(&peer);
        let reply_task = {
            let upstream = Arc::clone(&upstream);
            let downstream = Arc::clone(downstream);
            let last_active = last_active.clone();

            awak::spawn(async move {
                let mut buf = vec![0u8; RECV_SIZE];
                loop {
                    let (n, remote) = match upstream.recv_from(&mut buf).await {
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
                    let sealed = match sealer.seal(&source, &buf[..n]) {
                        Ok(packet) => packet,
                        Err(e) => {
                            log::debug!("UDP server seal reply: {e}");
                            continue;
                        }
                    };
                    let dst = *reply_peer.lock().unwrap();
                    if let Err(e) = downstream.send_to(&sealed, dst).await {
                        log::debug!("UDP server reply to {dst}: {e}");
                    }
                }
            })
        };

        Ok(Self {
            upstream,
            peer,
            last_active,
            _reply_task: reply_task,
        })
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        target: SocketAddr,
    ) -> io::Result<()> {
        match self
            .upstream
            .poll_send_to(cx, payload, dual_stack_addr(target))
        {
            Poll::Ready(Ok(_)) | Poll::Pending => Ok(()),
            Poll::Ready(Err(e)) => Err(e),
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
    buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, key: Key) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket),
            codec: Codec::new(key)?,
            sessions: HashMap::new(),
            buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        })
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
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

    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        (n, peer): (usize, SocketAddr),
    ) -> io::Result<()> {
        let now = Instant::now();
        let (target, session_id, payload) = self.codec.open(&self.buf[..n], now)?;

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

        match target {
            Address::Socket(addr) => session.poll_send_to(cx, &payload, addr),
            Address::Domain(host, port) => {
                let upstream = Arc::clone(&session.upstream);
                awak::spawn(async move {
                    match crate::resolver::resolve(&host).await {
                        Ok(ip) => {
                            let dst = dual_stack_addr(SocketAddr::new(ip, port));
                            if let Err(e) = upstream.send_to(&payload, dst).await {
                                log::debug!("UDP upstream send to {ip}:{port}: {e}");
                            }
                        }
                        Err(e) => log::debug!("UDP resolve {host} failed: {e}"),
                    }
                })
                .detach();
                Ok(())
            }
        }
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
            for &msg in &expected {
                let wire = legacy::seal(&key, &target, msg).unwrap();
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
            client
                .send_to(
                    &sealer.seal(&Address::Socket(addr_1), b"m1").unwrap(),
                    server_addr,
                )
                .await
                .unwrap();
            client
                .send_to(
                    &sealer.seal(&Address::Socket(addr_2), b"m2").unwrap(),
                    server_addr,
                )
                .await
                .unwrap();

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
            let (src, plain) = opener.open(&buf[..nr]).unwrap();
            assert_eq!(src, Address::Socket(addr_3));
            assert_eq!(&plain[..], b"hole-punch");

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
            let pkt_a = sealer.seal(&target_addr, b"from-a").unwrap();
            let pkt_b = sealer.seal(&target_addr, b"from-b").unwrap();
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
            let (src, plain) = opener.open(&buf[..n]).unwrap();
            assert_eq!(src, target_addr);
            assert_eq!(&plain[..], b"reply-b");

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
            let (_, plain) = opener.open(&buf[..n]).unwrap();
            assert_eq!(&plain[..], b"reply-b-2");
            assert!(
                timeout(Duration::from_millis(100), client_c.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            drop(relay_task);
        });
    }
}
