use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::Bytes;

use super::{
    AtomicInstant, MAX_PAYLOAD, MAX_PENDING_PACKETS, RECV_SIZE, Sealer, client_session, socks5,
};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{Connector, bind_udp};
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const MAX_BATCH_PACKETS: usize = 64;
const MAX_CLIENT_SESSIONS: usize = 1024;

/// Delivers decrypted upstream UDP replies back to a local peer (SOCKS5 socket or TUN device).
pub(crate) trait Downstream<K = SocketAddr>: Send + Sync + 'static {
    fn send_to<'a>(
        &'a self,
        key: K,
        remote_src: &'a Address,
        payload: &'a [u8],
        scratch: &'a mut Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;
}

struct Socks5Downstream(UdpSocket);

impl Downstream for Socks5Downstream {
    async fn send_to(
        &self,
        peer: SocketAddr,
        remote_src: &Address,
        payload: &[u8],
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        socks5::encode(remote_src, payload, scratch);
        self.0.send_to(scratch, peer).await.map(|_| ())
    }
}

pub(crate) async fn serve(local_addr: SocketAddr, dialer: Dialer) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening for SOCKS5 UDP on {local_addr}");
    Relay::new(socket, dialer).await
}

#[derive(Clone)]
pub(crate) struct Dialer {
    server_addr: SocketAddr,
    key: Key,
    connector: Connector,
}

impl Dialer {
    pub(crate) fn with_connector(server_addr: SocketAddr, key: Key, connector: Connector) -> Self {
        Self {
            server_addr,
            key,
            connector,
        }
    }

    fn generation(&self) -> u32 {
        self.connector.generation()
    }

    fn connect<K, D>(&self, downstream: Arc<D>, key: K) -> io::Result<Session>
    where
        K: Copy + fmt::Display + Send + Sync + 'static,
        D: Downstream<K>,
    {
        let (sealer, mut opener) = client_session(&self.key)?;
        let (upstream, generation) = self.connector.connect_udp_tagged(self.server_addr)?;
        let upstream = Arc::new(upstream);
        let last_active = AtomicInstant::new(Instant::now());
        let reply_task = {
            let upstream = Arc::clone(&upstream);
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
                            log::debug!("UDP client open reply for {key}: {e}");
                            continue;
                        }
                    };

                    last_active.update(Instant::now());
                    if let Err(e) = downstream.send_to(key, &source, plain, &mut send_buf).await {
                        log::debug!("UDP client reply to {key}: {e}");
                    }
                }
            })
        };

        Ok(Session {
            upstream,
            sealer,
            pending: VecDeque::new(),
            last_active,
            generation,
            _reply_task: reply_task,
        })
    }
}

struct Session {
    upstream: Arc<UdpSocket>,
    sealer: Sealer,
    pending: VecDeque<Bytes>,
    last_active: AtomicInstant,
    generation: u32,
    _reply_task: Task<()>,
}

impl Session {
    fn poll_flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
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
        cx: &mut Context,
        target: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx)?.is_pending() {
            if self.pending.len() >= MAX_PENDING_PACKETS {
                log::debug!("UDP client send queue full, dropping packet");
                return Poll::Pending;
            }
            self.sealer.seal(target, payload, send_buf)?;
            self.last_active.update(Instant::now());
            self.pending.push_back(Bytes::copy_from_slice(send_buf));
            return Poll::Pending;
        }

        self.sealer.seal(target, payload, send_buf)?;
        self.last_active.update(Instant::now());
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

/// Bounded, NIC-generation-aware encrypted UDP session table shared by SOCKS5 and TUN.
pub(crate) struct SessionManager<D, K = SocketAddr> {
    dialer: Dialer,
    downstream: Arc<D>,
    sessions: HashMap<K, Session>,
    stalled: HashSet<K>,
    send_buf: Vec<u8>,
}

impl<D, K> SessionManager<D, K>
where
    K: Eq + Hash + Copy + fmt::Display + Send + Sync + 'static,
    D: Downstream<K>,
{
    pub(crate) fn new(dialer: Dialer, downstream: Arc<D>) -> Self {
        Self {
            dialer,
            downstream,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
            send_buf: Vec::new(),
        }
    }

    pub(crate) fn poll_send_to(
        &mut self,
        cx: &mut Context,
        key: K,
        target: &Address,
        payload: &[u8],
    ) -> io::Result<()> {
        let current_gen = self.dialer.generation();
        if let Some(existing) = self.sessions.get(&key)
            && existing.generation != current_gen
        {
            self.sessions.remove(&key);
            self.stalled.remove(&key);
        }

        if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_CLIENT_SESSIONS {
            self.evict_lru();
        }

        let session = match self.sessions.entry(key) {
            Entry::Occupied(occupied) => occupied.into_mut(),
            Entry::Vacant(vacant) => {
                vacant.insert(self.dialer.connect(Arc::clone(&self.downstream), key)?)
            }
        };

        match session.poll_send(cx, target, payload, &mut self.send_buf) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Pending => {
                self.stalled.insert(key);
                Ok(())
            }
            Poll::Ready(Err(e)) => {
                self.sessions.remove(&key);
                self.stalled.remove(&key);
                Err(e)
            }
        }
    }

    pub(crate) fn poll_stalled(&mut self, cx: &mut Context) {
        if self.stalled.is_empty() {
            return;
        }
        let current_gen = self.dialer.generation();
        self.stalled.retain(|key| {
            let Some(session) = self.sessions.get_mut(key) else {
                return false;
            };
            if session.generation != current_gen {
                self.sessions.remove(key);
                return false;
            }
            match session.poll_flush(cx) {
                Poll::Pending => true,
                Poll::Ready(Ok(())) => false,
                Poll::Ready(Err(e)) => {
                    log::debug!("UDP client upstream send: {e}");
                    self.sessions.remove(key);
                    false
                }
            }
        });
    }

    pub(crate) fn sweep(&mut self, now: Instant, idle: Duration) {
        let current_gen = self.dialer.generation();
        self.sessions
            .retain(|_, session| session.generation == current_gen && session.active(now, idle));
        if !self.stalled.is_empty() {
            self.stalled.retain(|key| self.sessions.contains_key(key));
        }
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
}

/// Poll-driven client UDP relay speaking RFC 1928 SOCKS5 UDP locally and encrypted UDP upstream.
struct Relay {
    manager: SessionManager<Socks5Downstream>,
    recv_buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, dialer: Dialer) -> Self {
        let downstream = Arc::new(Socks5Downstream(socket));
        Self {
            manager: SessionManager::new(dialer, downstream),
            recv_buf: vec![0; RECV_SIZE],
            ticks: interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL),
        }
    }

    fn poll_recv(&mut self, cx: &mut Context) -> io::Result<bool> {
        let mut budget = MAX_BATCH_PACKETS;
        while budget > 0 {
            match self
                .manager
                .downstream
                .0
                .poll_recv_from(cx, &mut self.recv_buf)?
            {
                Poll::Ready((n, peer)) => {
                    budget -= 1;
                    let res = socks5::decode(&self.recv_buf[..n]).and_then(|(target, payload)| {
                        self.manager.poll_send_to(cx, peer, &target, payload)
                    });
                    if let Err(e) = res {
                        log::debug!("SOCKS5 UDP packet from {peer} dropped: {e}");
                    }
                }
                Poll::Pending => break,
            }
        }
        Ok(budget == 0)
    }
}

impl Future for Relay {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let this = self.get_mut();

        this.manager.poll_stalled(cx);
        if this.poll_recv(cx)? {
            cx.waker().wake_by_ref();
        }

        while this.ticks.poll_tick(cx).is_ready() {
            this.manager.sweep(Instant::now(), IDLE_TIMEOUT);
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::num::NonZeroU32;

    use super::*;
    use crate::cipher::Method;

    #[test]
    fn session_table_evicts_only_idle_peers() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut relay = Relay::new(
                local_sock,
                Dialer::with_connector(server_addr, key, Connector::direct()),
            );

            let base = Instant::now();
            let t_late = base + Duration::from_secs(20);
            let stale_peer: SocketAddr = (Ipv4Addr::LOCALHOST, 40001).into();
            let active_peer: SocketAddr = (Ipv4Addr::LOCALHOST, 40002).into();

            let s1 = relay
                .manager
                .dialer
                .connect(relay.manager.downstream.clone(), stale_peer)
                .unwrap();
            s1.last_active.update(base);
            let s2 = relay
                .manager
                .dialer
                .connect(relay.manager.downstream.clone(), active_peer)
                .unwrap();
            s2.last_active.update(t_late);
            relay.manager.sessions.insert(stale_peer, s1);
            relay.manager.sessions.insert(active_peer, s2);
            relay.manager.stalled.insert(stale_peer);
            relay.manager.stalled.insert(active_peer);

            relay
                .manager
                .sweep(t_late + Duration::from_secs(5), Duration::from_secs(10));
            assert!(!relay.manager.sessions.contains_key(&stale_peer));
            assert!(relay.manager.sessions.contains_key(&active_peer));
            assert!(!relay.manager.stalled.contains(&stale_peer));
            assert!(relay.manager.stalled.contains(&active_peer));
        });
    }

    #[test]
    fn generation_change_replaces_on_send_and_sweeps_stale_sessions() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let downstream = Arc::new(Socks5Downstream(local_sock));
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let connector = Connector::direct();
            let dialer = Dialer::with_connector(server_addr, key, connector.clone());
            let mut manager = SessionManager::new(dialer, downstream);

            let peer_a: SocketAddr = (Ipv4Addr::LOCALHOST, 41001).into();
            let peer_b: SocketAddr = (Ipv4Addr::LOCALHOST, 41002).into();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());
            let now = Instant::now();

            std::future::poll_fn(|cx| {
                Poll::Ready(manager.poll_send_to(cx, peer_a, &target, b"p1"))
            })
            .await
            .unwrap();
            std::future::poll_fn(|cx| {
                Poll::Ready(manager.poll_send_to(cx, peer_b, &target, b"p2"))
            })
            .await
            .unwrap();

            let old_port_a = manager.sessions[&peer_a]
                .upstream
                .local_addr()
                .unwrap()
                .port();
            assert_eq!(manager.sessions[&peer_a].generation, 0);
            assert_eq!(manager.sessions[&peer_b].generation, 0);

            // Simulate physical NIC switch (loopback server_addr exempts actual device bind).
            let peer_c: SocketAddr = (Ipv4Addr::LOCALHOST, 41003).into();
            std::future::poll_fn(|cx| {
                Poll::Ready(manager.poll_send_to(cx, peer_c, &target, b"p_stalled"))
            })
            .await
            .unwrap();
            manager.stalled.insert(peer_c);

            connector.set_interface_index(NonZeroU32::new(7));
            assert_eq!(connector.generation(), 1);

            // Stalled flush immediately drops sessions pinned to a stale generation.
            std::future::poll_fn(|cx| {
                manager.poll_stalled(cx);
                Poll::Ready(())
            })
            .await;
            assert!(!manager.sessions.contains_key(&peer_c));
            assert!(!manager.stalled.contains(&peer_c));

            // Next send from peer_a immediately replaces its bound session without waiting for sweep.
            std::future::poll_fn(|cx| {
                Poll::Ready(manager.poll_send_to(cx, peer_a, &target, b"p3"))
            })
            .await
            .unwrap();
            assert_eq!(manager.sessions[&peer_a].generation, 1);
            assert_ne!(
                manager.sessions[&peer_a]
                    .upstream
                    .local_addr()
                    .unwrap()
                    .port(),
                old_port_a
            );

            // Periodic sweep evicts peer_b whose generation is still 0, even though it isn't idle.
            manager.sweep(now, IDLE_TIMEOUT);
            assert!(manager.sessions.contains_key(&peer_a));
            assert!(!manager.sessions.contains_key(&peer_b));
        });
    }

    #[test]
    fn session_manager_evicts_least_recently_active_when_at_capacity() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let downstream = Arc::new(Socks5Downstream(local_sock));
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut manager = SessionManager::new(
                Dialer::with_connector(server_addr, key, Connector::direct()),
                downstream,
            );

            let t0 = Instant::now();
            let peer1: SocketAddr = (Ipv4Addr::LOCALHOST, 42001).into();
            let peer2: SocketAddr = (Ipv4Addr::LOCALHOST, 42002).into();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());

            std::future::poll_fn(|cx| Poll::Ready(manager.poll_send_to(cx, peer1, &target, b"1")))
                .await
                .unwrap();
            std::future::poll_fn(|cx| Poll::Ready(manager.poll_send_to(cx, peer2, &target, b"2")))
                .await
                .unwrap();
            manager.sessions[&peer1].last_active.update(t0);
            manager.sessions[&peer2]
                .last_active
                .update(t0 + Duration::from_secs(1));
            manager.stalled.insert(peer1);

            manager.evict_lru();
            assert_eq!(manager.sessions.len(), 1);
            assert!(!manager.sessions.contains_key(&peer1));
            assert!(!manager.stalled.contains(&peer1));
            assert!(manager.sessions.contains_key(&peer2));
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
            let mut relay = Relay::new(
                local_sock,
                Dialer::with_connector(server_addr, key, Connector::direct()),
            );

            let target = Address::Socket((Ipv4Addr::LOCALHOST, 5353).into());
            let mut session = relay
                .manager
                .dialer
                .connect(relay.manager.downstream.clone(), peer_addr)
                .unwrap();
            let mut wire = Vec::new();
            for seq in 0..MAX_PENDING_PACKETS as u16 {
                session
                    .sealer
                    .seal(&target, &seq.to_be_bytes(), &mut wire)
                    .unwrap();
                session.pending.push_back(Bytes::copy_from_slice(&wire));
            }
            relay.manager.sessions.insert(peer_addr, session);
            relay.manager.stalled.insert(peer_addr);

            let relay_task = awak::spawn(relay);

            let mut frame = Vec::new();
            socks5::encode(
                &target,
                &(MAX_PENDING_PACKETS as u16).to_be_bytes(),
                &mut frame,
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

            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let downstream = Arc::new(Socks5Downstream(local_sock));
            let peer_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 40003).into();
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut server_codec = super::super::Codec::new(key.clone()).unwrap();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 5353).into());

            let mut session = Dialer::with_connector(server_addr, key, Connector::direct())
                .connect(downstream, peer_addr)
                .unwrap();
            let mut send_buf = Vec::new();

            // 1) Direct path: arm ECONNREFUSED while port is closed, rebind, then send directly.
            std::future::poll_fn(|cx| session.poll_send(cx, &target, b"dropped-1", &mut send_buf))
                .await
                .unwrap();
            // Let the closed-port ICMP error be delivered before rebinding the server port.
            awak::time::delay_for(Duration::from_millis(20)).await;
            let server_sock = bind_udp(server_addr).unwrap();
            std::future::poll_fn(|cx| session.poll_send(cx, &target, b"direct", &mut send_buf))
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
            std::future::poll_fn(|cx| session.poll_send(cx, &target, b"dropped-2", &mut send_buf))
                .await
                .unwrap();
            // Same as above: ensure the queued flush path observes ECONNREFUSED.
            awak::time::delay_for(Duration::from_millis(20)).await;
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
