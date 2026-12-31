use std::collections::{HashMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use awak::Task;
use awak::net::UdpSocket;
use bytes::Bytes;
use futures_util::future::join_all;

use super::super::device::Device;
use super::super::packet::Datagram;
use super::route::TimedCache;
use crate::consts;
use crate::net::{Connector, canonical_addr};
use crate::udp::{AtomicInstant, is_transient_recv_error, with_bufs};

type SessionKey = (SocketAddr, bool);

struct Session {
    upstream: Arc<UdpSocket>,
    pending: VecDeque<(SocketAddr, Bytes)>,
    fake_remotes: Arc<RwLock<TimedCache<SocketAddr, IpAddr>>>,
    last_active: AtomicInstant,
    generation: u32,
    reply_task: Task<()>,
}

impl Session {
    fn bind(
        connector: &Connector,
        device: &Arc<Device>,
        peer: SocketAddr,
        is_ipv4: bool,
    ) -> io::Result<Self> {
        let (upstream, generation) = connector.bind_udp_tagged(is_ipv4)?;
        let upstream = Arc::new(upstream);
        let last_active = AtomicInstant::new(Instant::now());
        let fake_remotes = Arc::new(RwLock::new(TimedCache::<SocketAddr, IpAddr>::new(
            consts::TUN_UDP_MAX_FAKE_REMOTES,
        )));
        let reply = Reply {
            upstream: Arc::clone(&upstream),
            device: Arc::downgrade(device),
            peer,
            fake_remotes: Arc::clone(&fake_remotes),
            last_active: last_active.clone(),
        };
        let reply_task = awak::spawn(async move {
            while let Some(pkt) = poll_fn(|cx| reply.poll_batch(cx)).await {
                let Some(device) = reply.device.upgrade() else {
                    break;
                };
                if let Err(e) = device.send(&pkt).await {
                    log::debug!("TUN direct UDP reply to {}: {e}", reply.peer);
                }
            }
        });

        Ok(Self {
            upstream,
            pending: VecDeque::new(),
            fake_remotes,
            last_active,
            generation,
            reply_task,
        })
    }

    fn update_fake_mapping(&self, remote: SocketAddr, fake_dst: Option<SocketAddr>) {
        match fake_dst {
            None => {
                {
                    let fakes = self.fake_remotes.read().unwrap();
                    if fakes.is_empty() || fakes.peek(&remote).is_none() {
                        return;
                    }
                }
                self.fake_remotes.write().unwrap().remove(&remote);
            }
            Some(fake) => {
                let target_ip = fake.ip();
                if let Some((&ip, ts)) = self.fake_remotes.read().unwrap().peek(&remote)
                    && ip == target_ip
                    && ts.elapsed() < consts::TUN_UDP_FAKE_REMOTE_REFRESH
                {
                    return;
                }
                self.fake_remotes.write().unwrap().insert(remote, target_ip);
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context) -> Poll<()> {
        while let Some((remote, pkt)) = self.pending.front() {
            match ready!(self.upstream.poll_send_to(cx, pkt, *remote)) {
                Ok(_) => {
                    self.pending.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(e) => {
                    log::debug!("TUN direct UDP send to {remote}: {e}");
                    self.pending.pop_front();
                }
            }
        }
        Poll::Ready(())
    }

    fn poll_send_to(
        &mut self,
        cx: &mut Context,
        remote: SocketAddr,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.poll_flush(cx).is_pending() {
            if self.pending.len() < consts::UDP_MAX_PENDING_PACKETS {
                self.last_active.update(Instant::now());
                self.pending
                    .push_back((remote, Bytes::copy_from_slice(payload)));
            }
            return Poll::Pending;
        }

        self.last_active.update(Instant::now());
        loop {
            match self.upstream.poll_send_to(cx, payload, remote) {
                Poll::Ready(Ok(_)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.pending
                        .push_back((remote, Bytes::copy_from_slice(payload)));
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_active(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_active.get()) < idle
    }
}

struct Reply {
    upstream: Arc<UdpSocket>,
    device: Weak<Device>,
    peer: SocketAddr,
    fake_remotes: Arc<RwLock<TimedCache<SocketAddr, IpAddr>>>,
    last_active: AtomicInstant,
}

impl Reply {
    fn poll_batch(&self, cx: &mut Context) -> Poll<Option<Box<[u8]>>> {
        with_bufs(|recv, send| {
            let mut batch_now = None;
            for _ in 0..consts::MAX_BATCH_PACKETS {
                let (n, raw_remote) = match self.upstream.poll_recv_from(cx, recv) {
                    Poll::Ready(Ok((n, remote))) if n <= consts::UDP_MAX_PAYLOAD_LEN => (n, remote),
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(e)) if is_transient_recv_error(&e) => continue,
                    Poll::Ready(Err(_)) => return Poll::Ready(None),
                    Poll::Pending => return Poll::Pending,
                };

                let now = *batch_now.get_or_insert_with(|| {
                    let now = Instant::now();
                    self.last_active.update(now);
                    now
                });
                let remote = canonical_addr(raw_remote);
                let fake_ip = self.lookup_fake_ip(&remote, now);
                let src_addr = match fake_ip {
                    Some(ip) if ip.is_ipv4() == self.peer.is_ipv4() => {
                        SocketAddr::new(ip, remote.port())
                    }
                    None if remote.is_ipv4() == self.peer.is_ipv4() => remote,
                    _ => continue,
                };

                let Some(device) = self.device.upgrade() else {
                    return Poll::Ready(None);
                };
                if Datagram::encode(src_addr, self.peer, &recv[..n], send).is_ok() {
                    match device.poll_send(cx, send) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => {
                            log::debug!("TUN direct UDP reply to {}: {e}", self.peer);
                        }
                        Poll::Pending => return Poll::Ready(Some(send.as_slice().into())),
                    }
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }

    fn lookup_fake_ip(&self, remote: &SocketAddr, now: Instant) -> Option<IpAddr> {
        {
            let cache = self.fake_remotes.read().unwrap();
            if cache.is_empty() {
                return None;
            }
            let (&ip, ts) = cache.peek(remote)?;
            if now.saturating_duration_since(ts) < consts::TUN_UDP_FAKE_REMOTE_REFRESH {
                return Some(ip);
            }
        }
        self.fake_remotes
            .write()
            .unwrap()
            .get_refresh(remote, now)
            .copied()
    }
}

/// Bounded, NIC-generation-aware Full-Cone `DIRECT` UDP session table keyed by `(peer, is_ipv4)`.
pub(super) struct DirectTable {
    device: Arc<Device>,
    connector: Connector,
    sessions: HashMap<SessionKey, Session>,
    stalled: HashSet<SessionKey>,
}

impl DirectTable {
    pub(super) fn new(device: Arc<Device>, connector: Connector) -> Self {
        Self {
            device,
            connector,
            sessions: HashMap::new(),
            stalled: HashSet::new(),
        }
    }

    pub(super) fn send_to(
        &mut self,
        cx: &mut Context,
        peer: SocketAddr,
        fake_dst: Option<SocketAddr>,
        remote: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let key = (peer, remote.is_ipv4());
        let current_gen = self.connector.generation();
        let poll_res = if let Some(session) = self
            .sessions
            .get_mut(&key)
            .filter(|s| s.generation == current_gen)
        {
            session.update_fake_mapping(remote, fake_dst);
            session.poll_send_to(cx, remote, payload)
        } else {
            if self.sessions.remove(&key).is_some() {
                self.stalled.remove(&key);
            } else if self.sessions.len() >= consts::UDP_MAX_SESSIONS {
                self.evict_lru();
            }
            let mut session = Session::bind(&self.connector, &self.device, peer, remote.is_ipv4())?;
            session.update_fake_mapping(remote, fake_dst);
            let res = session.poll_send_to(cx, remote, payload);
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
                log::debug!("TUN direct UDP send to {remote}: {e}");
                Err(e)
            }
        }
    }

    pub(super) fn flush_stalled(&mut self, cx: &mut Context) {
        if self.stalled.is_empty() {
            return;
        }
        let current_gen = self.connector.generation();
        self.stalled.retain(|key| {
            let Some(session) = self.sessions.get_mut(key) else {
                return false;
            };
            if session.generation != current_gen {
                self.sessions.remove(key);
                return false;
            }
            session.poll_flush(cx).is_pending()
        });
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        let idle = consts::UDP_IDLE_TIMEOUT;
        let current_gen = self.connector.generation();
        self.sessions
            .retain(|_, s| s.generation == current_gen && s.is_active(now, idle));
        for session in self.sessions.values() {
            session.fake_remotes.write().unwrap().sweep(now, idle);
        }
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

    pub(super) async fn shutdown(&mut self) {
        self.stalled.clear();
        let tasks: Vec<_> = self.sessions.drain().map(|(_, s)| s.reply_task).collect();
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }
}
