use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use awak::time::{Interval, interval_at};
use bytes::Bytes;
use futures_util::future::join_all;

use super::{
    AtomicInstant, Opener, Sealer, client_pair, is_transient_recv_error, socks5, with_bufs,
};
use crate::addr::Address;
use crate::cipher::Key;
use crate::consts;
use crate::net::{Connector, bind_udp};

/// Delivers decrypted upstream UDP replies back to a local peer (SOCKS5 socket or TUN device).
pub(crate) trait Downstream<K = SocketAddr>: Send + Sync + 'static {
    fn poll_send_to(
        &self,
        cx: &mut Context,
        key: K,
        source: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>>;

    fn send_encoded<'a>(
        &'a self,
        key: K,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;
}

struct Socks5Downstream(UdpSocket);

impl Downstream for Socks5Downstream {
    fn poll_send_to(
        &self,
        cx: &mut Context,
        peer: SocketAddr,
        source: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        socks5::encode(source, payload, send_buf);
        self.0.poll_send_to(cx, send_buf, peer).map_ok(|_| ())
    }

    async fn send_encoded(&self, peer: SocketAddr, packet: &[u8]) -> io::Result<()> {
        self.0.send_to(packet, peer).await.map(|_| ())
    }
}

pub(crate) async fn serve(local_addr: SocketAddr, dialer: Dialer) -> io::Result<()> {
    let socket = bind_udp(local_addr)?;
    log::info!("listening for SOCKS5 UDP on {local_addr}");
    Relay::new(socket, dialer).run().await
}

#[derive(Clone)]
pub(crate) struct Dialer {
    server_addr: SocketAddr,
    key: Key,
    connector: Connector,
}

impl Dialer {
    pub(crate) fn new(server_addr: SocketAddr, key: Key) -> Self {
        Self::with_connector(server_addr, key, Connector::direct())
    }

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
        let (sealer, opener) = client_pair(&self.key)?;
        let (upstream, generation) = self.connector.connect_udp_tagged(self.server_addr)?;
        let upstream = Arc::new(upstream);
        let last_active = AtomicInstant::new(Instant::now());
        let mut reply = Reply {
            upstream: Arc::clone(&upstream),
            opener,
            downstream,
            key,
            last_active: last_active.clone(),
        };
        let reply_task = awak::spawn(async move {
            while let Some(pkt) = poll_fn(|cx| reply.poll_batch(cx)).await {
                if let Err(e) = reply.downstream.send_encoded(reply.key, &pkt).await {
                    log::debug!("UDP client reply to {}: {e}", reply.key);
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        break;
                    }
                }
            }
        });

        Ok(Session {
            upstream,
            sealer,
            pending: VecDeque::new(),
            last_active,
            generation,
            reply_task,
        })
    }
}

struct Reply<D, K> {
    upstream: Arc<UdpSocket>,
    opener: Opener,
    downstream: Arc<D>,
    key: K,
    last_active: AtomicInstant,
}

impl<D, K> Reply<D, K>
where
    K: Copy + fmt::Display,
    D: Downstream<K>,
{
    fn poll_batch(&mut self, cx: &mut Context) -> Poll<Option<Box<[u8]>>> {
        with_bufs(|recv, send| {
            let mut touched = false;
            for _ in 0..consts::MAX_BATCH_PACKETS {
                let n = match self.upstream.poll_recv(cx, recv) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) if is_transient_recv_error(&e) => {
                        log::debug!("UDP client upstream recv: {e}");
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        log::debug!("UDP client upstream session ended: {e}");
                        return Poll::Ready(None);
                    }
                    Poll::Pending => return Poll::Pending,
                };

                let (source, plain) = match self.opener.open(&mut recv[..n]) {
                    Ok(v) if v.1.len() <= consts::UDP_MAX_PAYLOAD_LEN => v,
                    Ok(_) => continue,
                    Err(e) => {
                        log::debug!("UDP client open reply for {}: {e}", self.key);
                        continue;
                    }
                };

                if !touched {
                    touched = true;
                    self.last_active.update(Instant::now());
                }
                match self
                    .downstream
                    .poll_send_to(cx, self.key, &source, plain, send)
                {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => {
                        log::debug!("UDP client reply to {}: {e}", self.key);
                        if e.kind() == io::ErrorKind::BrokenPipe {
                            return Poll::Ready(None);
                        }
                    }
                    Poll::Pending => return Poll::Ready(Some(send.as_slice().into())),
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

struct Session {
    upstream: Arc<UdpSocket>,
    sealer: Sealer,
    pending: VecDeque<Bytes>,
    last_active: AtomicInstant,
    generation: u32,
    reply_task: Task<()>,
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

    fn poll_send_to(
        &mut self,
        cx: &mut Context,
        target: &Address,
        payload: &[u8],
        send_buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx)?.is_pending() {
            if self.pending.len() >= consts::UDP_MAX_PENDING_PACKETS {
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

    fn is_active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

/// Bounded, NIC-generation-aware encrypted UDP session table shared by SOCKS5 and TUN.
pub(crate) struct SessionTable<D, K = SocketAddr> {
    dialer: Dialer,
    downstream: Arc<D>,
    sessions: HashMap<K, Session>,
    stalled: HashSet<K>,
    send_buf: Vec<u8>,
}

impl<D, K> SessionTable<D, K>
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

    pub(crate) fn send_to(
        &mut self,
        cx: &mut Context,
        key: K,
        target: &Address,
        payload: &[u8],
    ) -> io::Result<()> {
        let current_gen = self.dialer.generation();
        let poll_res = if let Some(session) = self
            .sessions
            .get_mut(&key)
            .filter(|s| s.generation == current_gen)
        {
            session.poll_send_to(cx, target, payload, &mut self.send_buf)
        } else {
            if self.sessions.remove(&key).is_some() {
                self.stalled.remove(&key);
            } else if self.sessions.len() >= consts::UDP_MAX_SESSIONS {
                self.evict_lru();
            }
            let mut session = self.dialer.connect(Arc::clone(&self.downstream), key)?;
            let res = session.poll_send_to(cx, target, payload, &mut self.send_buf);
            self.sessions.insert(key, session);
            res
        };

        match poll_res {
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

    pub(crate) fn flush_stalled(&mut self, cx: &mut Context) {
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
            .retain(|_, session| session.generation == current_gen && session.is_active(now, idle));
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

    pub(crate) async fn shutdown(&mut self) {
        self.stalled.clear();
        let tasks: Vec<_> = self.sessions.drain().map(|(_, s)| s.reply_task).collect();
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }
}

/// Poll-driven client UDP relay speaking RFC 1928 SOCKS5 UDP locally and encrypted UDP upstream.
struct Relay {
    sessions: SessionTable<Socks5Downstream>,
    recv_buf: Vec<u8>,
    ticks: Interval,
}

impl Relay {
    fn new(socket: UdpSocket, dialer: Dialer) -> Self {
        let downstream = Arc::new(Socks5Downstream(socket));
        Self {
            sessions: SessionTable::new(dialer, downstream),
            recv_buf: vec![0; consts::RECV_BUF_SIZE],
            ticks: interval_at(
                Instant::now() + consts::CHECK_INTERVAL,
                consts::CHECK_INTERVAL,
            ),
        }
    }

    async fn run(mut self) -> io::Result<()> {
        let res = poll_fn(|cx| self.poll_step(cx)).await;
        self.sessions.shutdown().await;
        res
    }

    fn poll_step(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.sessions.flush_stalled(cx);
        let _ = self.poll_recv(cx)?;

        while self.ticks.poll_tick(cx).is_ready() {
            self.sessions
                .sweep(Instant::now(), consts::UDP_IDLE_TIMEOUT);
        }

        Poll::Pending
    }

    fn poll_recv(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        for _ in 0..consts::MAX_BATCH_PACKETS {
            let (n, peer) = ready!(
                self.sessions
                    .downstream
                    .0
                    .poll_recv_from(cx, &mut self.recv_buf)
            )?;
            let res = socks5::decode(&self.recv_buf[..n])
                .and_then(|(target, payload)| self.sessions.send_to(cx, peer, &target, payload));
            if let Err(e) = res {
                log::debug!("SOCKS5 UDP packet from {peer} dropped: {e}");
            }
        }
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(()))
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
                .sessions
                .dialer
                .connect(relay.sessions.downstream.clone(), stale_peer)
                .unwrap();
            s1.last_active.update(base);
            let s2 = relay
                .sessions
                .dialer
                .connect(relay.sessions.downstream.clone(), active_peer)
                .unwrap();
            s2.last_active.update(t_late);
            relay.sessions.sessions.insert(stale_peer, s1);
            relay.sessions.sessions.insert(active_peer, s2);
            relay.sessions.stalled.insert(stale_peer);
            relay.sessions.stalled.insert(active_peer);

            relay
                .sessions
                .sweep(t_late + Duration::from_secs(5), Duration::from_secs(10));
            assert!(!relay.sessions.sessions.contains_key(&stale_peer));
            assert!(relay.sessions.sessions.contains_key(&active_peer));
            assert!(!relay.sessions.stalled.contains(&stale_peer));
            assert!(relay.sessions.stalled.contains(&active_peer));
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
            let mut table = SessionTable::new(dialer, downstream);

            let peer_a: SocketAddr = (Ipv4Addr::LOCALHOST, 41001).into();
            let peer_b: SocketAddr = (Ipv4Addr::LOCALHOST, 41002).into();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());
            let now = Instant::now();

            std::future::poll_fn(|cx| Poll::Ready(table.send_to(cx, peer_a, &target, b"p1")))
                .await
                .unwrap();
            std::future::poll_fn(|cx| Poll::Ready(table.send_to(cx, peer_b, &target, b"p2")))
                .await
                .unwrap();

            let old_port_a = table.sessions[&peer_a]
                .upstream
                .local_addr()
                .unwrap()
                .port();
            assert_eq!(table.sessions[&peer_a].generation, 0);
            assert_eq!(table.sessions[&peer_b].generation, 0);

            // Simulate physical NIC switch (loopback server_addr exempts actual device bind).
            let peer_c: SocketAddr = (Ipv4Addr::LOCALHOST, 41003).into();
            std::future::poll_fn(|cx| {
                Poll::Ready(table.send_to(cx, peer_c, &target, b"p_stalled"))
            })
            .await
            .unwrap();
            table.stalled.insert(peer_c);

            connector.update_network(NonZeroU32::new(7));
            assert_eq!(connector.generation(), 1);

            // Stalled flush immediately drops sessions pinned to a stale generation.
            std::future::poll_fn(|cx| {
                table.flush_stalled(cx);
                Poll::Ready(())
            })
            .await;
            assert!(!table.sessions.contains_key(&peer_c));
            assert!(!table.stalled.contains(&peer_c));

            // Next send from peer_a immediately replaces its bound session without waiting for sweep.
            std::future::poll_fn(|cx| Poll::Ready(table.send_to(cx, peer_a, &target, b"p3")))
                .await
                .unwrap();
            assert_eq!(table.sessions[&peer_a].generation, 1);
            assert_ne!(
                table.sessions[&peer_a]
                    .upstream
                    .local_addr()
                    .unwrap()
                    .port(),
                old_port_a
            );

            // Periodic sweep evicts peer_b whose generation is still 0, even though it isn't idle.
            table.sweep(now, consts::UDP_IDLE_TIMEOUT);
            assert!(table.sessions.contains_key(&peer_a));
            assert!(!table.sessions.contains_key(&peer_b));
        });
    }

    #[test]
    fn session_table_evicts_least_recently_active_when_at_capacity() {
        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let local_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let downstream = Arc::new(Socks5Downstream(local_sock));
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut table = SessionTable::new(
                Dialer::with_connector(server_addr, key, Connector::direct()),
                downstream,
            );

            let t0 = Instant::now();
            let peer1: SocketAddr = (Ipv4Addr::LOCALHOST, 42001).into();
            let peer2: SocketAddr = (Ipv4Addr::LOCALHOST, 42002).into();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());

            std::future::poll_fn(|cx| Poll::Ready(table.send_to(cx, peer1, &target, b"1")))
                .await
                .unwrap();
            std::future::poll_fn(|cx| Poll::Ready(table.send_to(cx, peer2, &target, b"2")))
                .await
                .unwrap();
            table.sessions[&peer1].last_active.update(t0);
            table.sessions[&peer2]
                .last_active
                .update(t0 + Duration::from_secs(1));
            table.stalled.insert(peer1);

            table.evict_lru();
            assert_eq!(table.sessions.len(), 1);
            assert!(!table.sessions.contains_key(&peer1));
            assert!(!table.stalled.contains(&peer1));
            assert!(table.sessions.contains_key(&peer2));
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
                .sessions
                .dialer
                .connect(relay.sessions.downstream.clone(), peer_addr)
                .unwrap();
            let mut wire = Vec::new();
            for seq in 0..consts::UDP_MAX_PENDING_PACKETS as u16 {
                session
                    .sealer
                    .seal(&target, &seq.to_be_bytes(), &mut wire)
                    .unwrap();
                session.pending.push_back(Bytes::copy_from_slice(&wire));
            }
            relay.sessions.sessions.insert(peer_addr, session);
            relay.sessions.stalled.insert(peer_addr);

            let relay_task = awak::spawn(relay.run());

            let mut frame = Vec::new();
            socks5::encode(
                &target,
                &(consts::UDP_MAX_PENDING_PACKETS as u16).to_be_bytes(),
                &mut frame,
            );
            peer_sock.send_to(&frame, local_addr).await.unwrap();

            let mut buf = [0u8; 256];
            for expected in 0..=consts::UDP_MAX_PENDING_PACKETS as u16 {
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
            std::future::poll_fn(|cx| {
                session.poll_send_to(cx, &target, b"dropped-1", &mut send_buf)
            })
            .await
            .unwrap();
            // Let the closed-port ICMP error be delivered before rebinding the server port.
            awak::time::delay_for(Duration::from_millis(20)).await;
            let server_sock = bind_udp(server_addr).unwrap();
            std::future::poll_fn(|cx| session.poll_send_to(cx, &target, b"direct", &mut send_buf))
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
                session.poll_send_to(cx, &target, b"dropped-2", &mut send_buf)
            })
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

    #[test]
    fn reply_task_handles_backpressure_slow_path() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct MockDownstream {
            stall_once: AtomicBool,
            delivered: Mutex<Vec<Vec<u8>>>,
        }

        impl Downstream for MockDownstream {
            fn poll_send_to(
                &self,
                _cx: &mut Context,
                _key: SocketAddr,
                source: &Address,
                payload: &[u8],
                send_buf: &mut Vec<u8>,
            ) -> Poll<io::Result<()>> {
                socks5::encode(source, payload, send_buf);
                if self.stall_once.swap(false, Ordering::AcqRel) {
                    Poll::Pending
                } else {
                    self.delivered.lock().unwrap().push(send_buf.clone());
                    Poll::Ready(Ok(()))
                }
            }

            async fn send_encoded(&self, _key: SocketAddr, packet: &[u8]) -> io::Result<()> {
                awak::time::delay_for(Duration::from_millis(5)).await;
                self.delivered.lock().unwrap().push(packet.to_vec());
                Ok(())
            }
        }

        awak::block_on(async {
            let server_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let server_addr = server_sock.local_addr().unwrap();
            let downstream = Arc::new(MockDownstream {
                stall_once: AtomicBool::new(true),
                delivered: Mutex::new(Vec::new()),
            });
            let peer_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 43001).into();
            let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let mut server_codec = super::super::Codec::new(key.clone()).unwrap();
            let target = Address::Socket((Ipv4Addr::LOCALHOST, 5353).into());

            let mut session = Dialer::with_connector(server_addr, key, Connector::direct())
                .connect(Arc::clone(&downstream), peer_addr)
                .unwrap();

            let mut wire = Vec::new();
            std::future::poll_fn(|cx| session.poll_send_to(cx, &target, b"hello", &mut wire))
                .await
                .unwrap();

            let mut rx = [0u8; 256];
            let (n, client_ep) =
                awak::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut rx))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, sid, _) = server_codec.open(&mut rx[..n], Instant::now()).unwrap();
            let sealer = server_codec.sealer(sid).unwrap();

            for reply_payload in [&b"reply-slow"[..], &b"reply-fast"[..]] {
                sealer.seal(&target, reply_payload, &mut wire).unwrap();
                server_sock.send_to(&wire, client_ep).await.unwrap();
                awak::time::delay_for(Duration::from_millis(15)).await;
            }

            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let count = downstream.delivered.lock().unwrap().len();
                if count == 2 {
                    break;
                }
                assert!(Instant::now() < deadline, "timed out waiting for replies");
                awak::time::delay_for(Duration::from_millis(5)).await;
            }

            let delivered = downstream.delivered.lock().unwrap();
            assert_eq!(
                socks5::decode(&delivered[0]).unwrap(),
                (target.clone(), &b"reply-slow"[..])
            );
            assert_eq!(
                socks5::decode(&delivered[1]).unwrap(),
                (target, &b"reply-fast"[..])
            );
        });
    }
}
