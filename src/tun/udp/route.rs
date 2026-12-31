use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use awak::Task;
use bytes::Bytes;
use futures_util::future::join_all;

use super::super::packet::{Datagram, FlowKey};
use super::super::router::{Route, RoutePlan, Router, Target};
use crate::consts;
use crate::net::Connector;

/// Bounded timestamped map evicting the least-recently-refreshed entry when at capacity.
pub(super) struct TimedCache<K, V> {
    entries: HashMap<K, (V, Instant)>,
    capacity: usize,
}

impl<K: Eq + Hash + Copy, V> TimedCache<K, V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn peek(&self, key: &K) -> Option<(&V, Instant)> {
        self.entries.get(key).map(|(val, ts)| (val, *ts))
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, (value, Instant::now()));
    }

    pub(super) fn remove(&mut self, key: &K) {
        self.entries.remove(key);
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    pub(super) fn get_refresh(&mut self, key: &K, now: Instant) -> Option<&V> {
        self.entries.get_mut(key).map(|(val, ts)| {
            *ts = now;
            &*val
        })
    }

    fn get_ttl(&self, key: &K, now: Instant, ttl: Duration) -> Option<&V> {
        self.entries
            .get(key)
            .and_then(|(val, ts)| (now.saturating_duration_since(*ts) < ttl).then_some(val))
    }

    pub(super) fn sweep(&mut self, now: Instant, idle: Duration) {
        if !self.entries.is_empty() {
            self.entries
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < idle);
        }
    }
}

type RouteKey = (SocketAddr, bool);
type RouteEpoch = (u32, u64);

struct ResolvingRoute {
    target: Target,
    first_pkt: Vec<u8>,
    packets: VecDeque<(FlowKey, Bytes)>,
    epoch: RouteEpoch,
    task: Task<Route>,
}

pub(super) struct ResolvedBatch {
    pub(super) route: Route,
    pub(super) first_pkt: Vec<u8>,
    pub(super) packets: VecDeque<(FlowKey, Bytes)>,
}

/// Bounded, epoch-invalidated UDP route cache and in-flight async rule/DNS coalescer.
pub(super) struct RouteTable {
    router: Arc<Router>,
    connector: Connector,
    epoch: RouteEpoch,
    cache: TimedCache<RouteKey, Route>,
    resolving: HashMap<RouteKey, ResolvingRoute>,
}

impl RouteTable {
    pub(super) fn new(router: Arc<Router>, connector: Connector) -> Self {
        let epoch = (connector.generation(), router.evict_epoch());
        Self {
            router,
            connector,
            epoch,
            cache: TimedCache::new(consts::UDP_MAX_SESSIONS),
            resolving: HashMap::new(),
        }
    }

    fn sync(&mut self) {
        let epoch = (self.connector.generation(), self.router.evict_epoch());
        if epoch != self.epoch {
            self.cache.clear();
            self.epoch = epoch;
        }
    }

    pub(super) fn resolve(&mut self, dgram: &Datagram<'_>, now: Instant) -> Option<Route> {
        self.sync();
        let flow = dgram.flow();
        let key = (flow.dst, flow.src.is_ipv4());
        if let Some(route) = self.cache.get_ttl(&key, now, consts::TUN_UDP_ROUTE_TTL) {
            return Some(route.clone());
        }

        let pending = match self.router.plan_udp(flow) {
            RoutePlan::Ready(route) => {
                if !matches!(route, Route::Unresolved) {
                    self.cache.insert(key, route.clone());
                }
                return Some(route);
            }
            RoutePlan::Pending(pending) => pending,
        };

        if let Some(entry) = self.resolving.get_mut(&key) {
            if entry.target == pending.target {
                if entry.packets.len() < consts::TUN_UDP_MAX_RESOLVING_FLOWS {
                    entry
                        .packets
                        .push_back((flow, Bytes::copy_from_slice(dgram.payload)));
                }
                return None;
            }
            self.resolving.remove(&key);
        }

        if self.resolving.len() >= consts::TUN_UDP_MAX_RESOLVING_FLOWS {
            return None;
        }
        let target = pending.target.clone();
        let mut packets = VecDeque::with_capacity(4);
        packets.push_back((flow, Bytes::copy_from_slice(dgram.payload)));
        let first_pkt = dgram.raw[..dgram.raw.len().min(128)].to_vec();
        let router = Arc::clone(&self.router);
        let task = awak::spawn(async move { router.resolve_pending(pending).await });

        self.resolving.insert(
            key,
            ResolvingRoute {
                target,
                first_pkt,
                packets,
                epoch: self.epoch,
                task,
            },
        );
        None
    }

    pub(super) fn poll_resolved(&mut self, cx: &mut Context) -> Vec<ResolvedBatch> {
        self.sync();
        if self.resolving.is_empty() {
            return Vec::new();
        }
        let mut finished = Vec::new();
        for (&key, entry) in &mut self.resolving {
            if let Poll::Ready(route) = Pin::new(&mut entry.task).poll(cx) {
                finished.push((key, route));
            }
        }
        let mut out = Vec::with_capacity(finished.len());
        for (key, route) in finished {
            let Some(entry) = self.resolving.remove(&key) else {
                continue;
            };
            if let Route::Direct { remote, .. } = &route
                && remote.is_ipv6()
                && !remote.ip().is_loopback()
                && !self.router.ipv6_enabled()
            {
                continue;
            }
            if entry.epoch == self.epoch && !matches!(route, Route::Unresolved) {
                self.cache.insert(key, route.clone());
            }
            out.push(ResolvedBatch {
                route,
                first_pkt: entry.first_pkt,
                packets: entry.packets,
            });
        }
        out
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        self.sync();
        self.cache.sweep(now, consts::TUN_UDP_ROUTE_TTL);
    }

    pub(super) async fn shutdown(&mut self) {
        self.cache.clear();
        let tasks: Vec<_> = self
            .resolving
            .drain()
            .map(|(_, entry)| entry.task)
            .collect();
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_cache_get_ttl_does_not_extend_write_timestamp() {
        let mut cache = TimedCache::new(4);
        cache.insert(1u32, "v1");
        let base = cache.entries.get(&1).unwrap().1;
        let ttl = Duration::from_secs(60);

        assert_eq!(
            cache.get_ttl(&1, base + Duration::from_secs(30), ttl),
            Some(&"v1")
        );
        // Even after a hit at +30s, strict write-TTL must expire at +61s.
        assert_eq!(cache.get_ttl(&1, base + Duration::from_secs(61), ttl), None);
    }
}
