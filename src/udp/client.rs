use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use async_task::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::{BufMut, Bytes};

use super::{AtomicInstant, MAX_PAYLOAD, MAX_PENDING_PACKETS, RECV_SIZE, Sealer, client_session};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{bind_udp, open_udp_upstream};
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const MAX_BATCH_PACKETS: usize = 64;

pub(crate) async fn serve(
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    key: Key,
) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening for SOCKS5 UDP on {local_addr}");
    Relay::new(socket, server_addr, key).await
}

struct Session {
    upstream: Arc<UdpSocket>,
    sealer: Sealer,
    pending: VecDeque<Bytes>,
    last_active: AtomicInstant,
    _reply_task: Task<()>,
}

impl Session {
    fn connect(
        key: &Key,
        downstream: &Arc<UdpSocket>,
        server_addr: SocketAddr,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<Self> {
        let (sealer, mut opener) = client_session(key)?;
        let upstream = Arc::new(open_udp_upstream(server_addr)?);
        let last_active = AtomicInstant::new(now);
        let reply_task = {
            let upstream = Arc::clone(&upstream);
            let downstream = Arc::clone(downstream);
            let last_active = last_active.clone();

            awak::spawn(async move {
                let mut recv_buf = vec![0u8; RECV_SIZE];
                let mut send_buf = Vec::new();
                loop {
                    let n = match upstream.recv(&mut recv_buf).await {
                        Ok(n) => n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                            ) =>
                        {
                            log::debug!("UDP client upstream recv: {e}");
                            continue;
                        }
                        Err(e) => {
                            log::debug!("UDP client upstream session ended: {e}");
                            break;
                        }
                    };

                    let (source, plain) = match opener.open(&mut recv_buf[..n]) {
                        Ok(v) if v.1.len() <= MAX_PAYLOAD => v,
                        Ok(_) => continue,
                        Err(e) => {
                            log::debug!("UDP client open reply for {peer}: {e}");
                            continue;
                        }
                    };

                    last_active.update(Instant::now());
                    encode_datagram(&mut send_buf, &source, plain);
                    if let Err(e) = downstream.send_to(&send_buf, peer).await {
                        log::debug!("UDP client reply to {peer}: {e}");
                    }
                }
            })
        };

        Ok(Self {
            upstream,
            sealer,
            pending: VecDeque::new(),
            last_active,
            _reply_task: reply_task,
        })
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(wire) = self.pending.front() {
            match ready!(self.upstream.poll_send(cx, wire)) {
                Ok(_) => {
                    self.pending.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    log::debug!("UDP client upstream send: {e}");
                }
                Err(e) => {
                    self.pending.clear();
                    return Poll::Ready(Err(e));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        target: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
        now: Instant,
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx)?.is_pending() {
            if self.pending.len() >= MAX_PENDING_PACKETS {
                log::debug!("UDP client send queue full, dropping packet");
                return Poll::Pending;
            }
            self.sealer.seal(target, payload, send_buf)?;
            self.last_active.update(now);
            self.pending.push_back(Bytes::copy_from_slice(send_buf));
            return Poll::Pending;
        }

        self.sealer.seal(target, payload, send_buf)?;
        self.last_active.update(now);
        loop {
            match self.upstream.poll_send(cx, send_buf) {
                Poll::Ready(Ok(_)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    log::debug!("UDP client upstream send: {e}");
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.pending.push_back(Bytes::copy_from_slice(send_buf));
                    return Poll::Pending;
                }
            }
        }
    }

    fn active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

/// Poll-driven client UDP relay speaking RFC 1928 SOCKS5 UDP locally and encrypted UDP upstream.
struct Relay {
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    key: Key,
    sessions: HashMap<SocketAddr, Session>,
    stalled: HashSet<SocketAddr>,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, server_addr: SocketAddr, key: Key) -> Self {
        Self {
            socket: Arc::new(socket),
            server_addr,
            key,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
            recv_buf: vec![0; RECV_SIZE],
            send_buf: Vec::new(),
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        }
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self.socket.poll_recv_from(cx, &mut self.recv_buf)? {
                Poll::Ready(v) => {
                    budget -= 1;
                    if let Err(e) = self.poll_send_to(cx, v) {
                        log::debug!("SOCKS5 UDP packet from {} dropped: {e}", v.1);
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
        let (target, payload) = decode_datagram(&self.recv_buf[..n])?;
        let now = Instant::now();

        let session = match self.sessions.entry(peer) {
            Entry::Occupied(occupied) => occupied.into_mut(),
            Entry::Vacant(vacant) => vacant.insert(Session::connect(
                &self.key,
                &self.socket,
                self.server_addr,
                peer,
                now,
            )?),
        };

        match session.poll_send(cx, &target, payload, &mut self.send_buf, now) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Pending => {
                self.stalled.insert(peer);
                Ok(())
            }
            Poll::Ready(Err(e)) => {
                self.sessions.remove(&peer);
                self.stalled.remove(&peer);
                Err(e)
            }
        }
    }

    fn poll_stalled(&mut self, cx: &mut Context<'_>) {
        if self.stalled.is_empty() {
            return;
        }
        self.stalled.retain(|peer| {
            let Some(session) = self.sessions.get_mut(peer) else {
                return false;
            };
            match session.poll_flush(cx) {
                Poll::Pending => true,
                Poll::Ready(Ok(())) => false,
                Poll::Ready(Err(e)) => {
                    log::debug!("UDP client upstream send: {e}");
                    self.sessions.remove(peer);
                    false
                }
            }
        });
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
        if !self.stalled.is_empty() {
            self.stalled.retain(|peer| self.sessions.contains_key(peer));
        }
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

fn encode_datagram(dst: &mut Vec<u8>, source: &Address, payload: &[u8]) {
    dst.clear();
    dst.reserve(3 + source.encoded_len() + payload.len());
    dst.put_bytes(0, 3);
    source.encode(dst);
    dst.put_slice(payload);
}

fn decode_datagram(packet: &[u8]) -> io::Result<(Address, &[u8])> {
    match packet {
        [0, 0, 0, rest @ ..] => {
            let (consumed, target) = Address::decode(rest)?;
            Ok((target, &rest[consumed..]))
        }
        [0, 0, _, ..] => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SOCKS5 UDP fragmentation is not supported",
        )),
        [_, _, _, ..] => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-zero SOCKS5 UDP reserved bytes",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "SOCKS5 UDP packet too short",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::cipher::Method;

    #[test]
    fn socks5_udp_frame_round_trip_and_fragment_rejection() {
        let mut buf = Vec::new();
        let cases = [
            Address::Socket((Ipv4Addr::new(1, 1, 1, 1), 53).into()),
            Address::Socket((Ipv6Addr::LOCALHOST, 8080).into()),
            Address::Domain("dns.google".to_owned(), 853),
        ];
        for addr in cases {
            encode_datagram(&mut buf, &addr, b"hello-socks5-udp");
            let (decoded, payload) = decode_datagram(&buf).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(payload, b"hello-socks5-udp");
        }

        // Truncated packets.
        assert!(decode_datagram(&[0, 0]).is_err());
        assert!(decode_datagram(&[0, 0, 0]).is_err());

        // Non-zero RSV bytes must be rejected.
        encode_datagram(
            &mut buf,
            &Address::from_host_port("127.0.0.1", 53).unwrap(),
            b"x",
        );
        buf[1] = 1;
        assert!(decode_datagram(&buf).is_err());

        // Fragmented SOCKS5 UDP packets (FRAG != 0) must be dropped per RFC 1928.
        encode_datagram(
            &mut buf,
            &Address::from_host_port("127.0.0.1", 53).unwrap(),
            b"x",
        );
        buf[2] = 1;
        assert_eq!(
            decode_datagram(&buf).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn session_table_evicts_only_idle_peers() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut relay = Relay::new(local_sock, server_addr, key);

            let base = Instant::now();
            let t_late = base + Duration::from_secs(20);
            let stale_peer: SocketAddr = (Ipv4Addr::LOCALHOST, 40001).into();
            let active_peer: SocketAddr = (Ipv4Addr::LOCALHOST, 40002).into();

            let s1 = Session::connect(
                &relay.key,
                &relay.socket,
                relay.server_addr,
                stale_peer,
                base,
            )
            .unwrap();
            let s2 = Session::connect(
                &relay.key,
                &relay.socket,
                relay.server_addr,
                active_peer,
                t_late,
            )
            .unwrap();
            relay.sessions.insert(stale_peer, s1);
            relay.sessions.insert(active_peer, s2);
            relay.stalled.insert(stale_peer);
            relay.stalled.insert(active_peer);

            relay.sweep_idle(t_late + Duration::from_secs(5), Duration::from_secs(10));
            assert!(!relay.sessions.contains_key(&stale_peer));
            assert!(relay.sessions.contains_key(&active_peer));
            assert!(!relay.stalled.contains(&stale_peer));
            assert!(relay.stalled.contains(&active_peer));
        });
    }

    #[test]
    fn stalled_session_flushes_pending_queue_in_fifo_order() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let local_addr = local_sock.local_addr().unwrap();
            let peer_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let peer_addr = peer_sock.local_addr().unwrap();

            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut server_codec = super::super::Codec::new(key.clone()).unwrap();
            let mut relay = Relay::new(local_sock, server_addr, key);

            let target = Address::Socket((Ipv4Addr::LOCALHOST, 5353).into());
            let mut session = Session::connect(
                &relay.key,
                &relay.socket,
                server_addr,
                peer_addr,
                Instant::now(),
            )
            .unwrap();
            let mut wire = Vec::new();
            for seq in 0..MAX_PENDING_PACKETS as u16 {
                session
                    .sealer
                    .seal(&target, &seq.to_be_bytes(), &mut wire)
                    .unwrap();
                session.pending.push_back(Bytes::copy_from_slice(&wire));
            }
            relay.sessions.insert(peer_addr, session);
            relay.stalled.insert(peer_addr);

            let relay_task = awak::spawn(relay);

            let mut frame = Vec::new();
            encode_datagram(
                &mut frame,
                &target,
                &(MAX_PENDING_PACKETS as u16).to_be_bytes(),
            );
            peer_sock.send_to(&frame, local_addr).await.unwrap();

            let mut buf = [0u8; 256];
            for expected in 0..=MAX_PENDING_PACKETS as u16 {
                let (n, _) =
                    awak::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let (decoded_target, _, plain) =
                    server_codec.open(&mut buf[..n], Instant::now()).unwrap();
                assert_eq!(decoded_target, target);
                assert_eq!(plain, &expected.to_be_bytes());
            }

            drop(relay_task);
        });
    }

    #[test]
    fn connection_refused_retries_without_dropping_packet() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            drop(server_sock);

            let local_sock = Arc::new(bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap());
            let peer_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 40003).into();
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut server_codec = super::super::Codec::new(key.clone()).unwrap();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 5353).into());

            let mut session =
                Session::connect(&key, &local_sock, server_addr, peer_addr, Instant::now())
                    .unwrap();
            let mut send_buf = Vec::new();

            // 1) Direct path: arm ECONNREFUSED while port is closed, rebind, then send directly.
            std::future::poll_fn(|cx| {
                session.poll_send(cx, &target, b"dropped-1", &mut send_buf, Instant::now())
            })
            .await
            .unwrap();
            let server_sock = bind_udp(server_addr).unwrap();
            std::future::poll_fn(|cx| {
                session.poll_send(cx, &target, b"direct", &mut send_buf, Instant::now())
            })
            .await
            .unwrap();

            let mut buf = [0u8; 256];
            let (n, _) =
                awak::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, _, plain) = server_codec.open(&mut buf[..n], Instant::now()).unwrap();
            assert_eq!(plain, b"direct");
            drop(server_sock);

            // 2) Queued flush path: arm ECONNREFUSED again, rebind, then flush queued packet.
            std::future::poll_fn(|cx| {
                session.poll_send(cx, &target, b"dropped-2", &mut send_buf, Instant::now())
            })
            .await
            .unwrap();
            let server_sock = bind_udp(server_addr).unwrap();
            session
                .sealer
                .seal(&target, b"queued", &mut send_buf)
                .unwrap();
            session.pending.push_back(Bytes::from(send_buf));
            std::future::poll_fn(|cx| session.poll_flush(cx))
                .await
                .unwrap();

            let (n, _) =
                awak::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, _, plain) = server_codec.open(&mut buf[..n], Instant::now()).unwrap();
            assert_eq!(plain, b"queued");
        });
    }
}
