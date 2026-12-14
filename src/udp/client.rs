use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_task::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::BufMut;

use super::{AtomicInstant, MAX_PAYLOAD, RECV_SIZE, Sealer, client_session};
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
                        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                            log::debug!("UDP client upstream recv: {e}");
                            continue;
                        }
                        Err(e) => {
                            log::debug!("UDP client upstream session ended: {e}");
                            break;
                        }
                    };

                    let (source, plain) = match opener.open(&recv_buf[..n]) {
                        Ok(v) if v.1.len() <= MAX_PAYLOAD => v,
                        Ok(_) => continue,
                        Err(e) => {
                            log::debug!("UDP client open reply for {peer}: {e}");
                            continue;
                        }
                    };

                    last_active.update(Instant::now());
                    encode_datagram(&mut send_buf, &source, &plain);
                    if let Err(e) = downstream.send_to(&send_buf, peer).await {
                        log::debug!("UDP client reply to {peer}: {e}");
                    }
                }
            })
        };

        Ok(Self {
            upstream,
            sealer,
            last_active,
            _reply_task: reply_task,
        })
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
    buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, server_addr: SocketAddr, key: Key) -> Self {
        Self {
            socket: Arc::new(socket),
            server_addr,
            key,
            sessions: HashMap::new(),
            buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        }
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self.socket.poll_recv_from(cx, &mut self.buf)? {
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
        let (target, payload) = decode_datagram(&self.buf[..n])?;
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
        let wire = session.sealer.seal(&target, payload)?;
        session.last_active.update(now);

        match session.upstream.poll_send(cx, &wire) {
            Poll::Ready(Ok(_)) | Poll::Pending => Ok(()),
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("UDP client upstream send: {e}");
                Ok(())
            }
            Poll::Ready(Err(e)) => {
                self.sessions.remove(&peer);
                Err(e)
            }
        }
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, session| session.active(now, idle));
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

            relay.sweep_idle(t_late + Duration::from_secs(5), Duration::from_secs(10));
            assert!(!relay.sessions.contains_key(&stale_peer));
            assert!(relay.sessions.contains_key(&active_peer));
        });
    }
}
