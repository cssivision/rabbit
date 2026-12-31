use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use smoltcp::wire::Ipv6Cidr;

use super::dns::{self, FakeIpPool};
use super::packet::FlowKey;
use super::rule::{self, Action, Protocol, resolve_direct};
use crate::addr::Address;
use crate::config;
use crate::consts;
use crate::net::{Connector, canonical_addr};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    pub(super) addr: Address,
    pub(super) fake_dst: Option<SocketAddr>,
}

#[derive(Clone)]
pub(super) enum Route {
    Proxy(Target),
    Direct {
        remote: SocketAddr,
        fake_dst: Option<SocketAddr>,
    },
    Reject,
    Drop,
    Unresolved,
}

pub(super) enum RoutePlan {
    Ready(Route),
    Pending(PendingRoute),
}

pub(super) struct PendingRoute {
    proto: Protocol,
    pub(super) target: Target,
    sync_action: Option<Action>,
    prefer_v4: bool,
}

/// Pure L3/L4 routing policy, Fake-IP reverse lookup, and `:53` DNS engine shared by TCP and UDP.
pub(super) struct Router {
    pool: Arc<FakeIpPool>,
    dns: Arc<dns::Engine>,
    rules: rule::Engine,
    v4_broadcast: Option<Ipv4Addr>,
    has_tcp_proxy: bool,
    has_udp_proxy: bool,
    ipv6_enabled: AtomicBool,
    snapshot_ticks: AtomicU32,
}

impl Router {
    pub(super) fn new(
        cfg: &config::Tun,
        reserved_ips: &[IpAddr],
        connector: Connector,
        has_tcp_proxy: bool,
        has_udp_proxy: bool,
    ) -> io::Result<Self> {
        let pool = Arc::new(FakeIpPool::new(
            cfg.ipv4_cidr,
            cfg.ipv6_cidr,
            reserved_ips,
            &cfg.fake_ip_snapshot,
        )?);
        let rules = rule::Engine::new(cfg)?;
        let dns = Arc::new(dns::Engine::new(
            Arc::clone(&pool),
            connector,
            cfg.dns_upstream,
        ));
        Ok(Self::from_parts(
            pool,
            dns,
            rules,
            has_tcp_proxy,
            has_udp_proxy,
        ))
    }

    pub(super) fn from_parts(
        pool: Arc<FakeIpPool>,
        dns: Arc<dns::Engine>,
        rules: rule::Engine,
        has_tcp_proxy: bool,
        has_udp_proxy: bool,
    ) -> Self {
        let v4_broadcast = pool.ipv4_cidr().broadcast();
        Self {
            pool,
            dns,
            rules,
            v4_broadcast,
            has_tcp_proxy,
            has_udp_proxy,
            ipv6_enabled: AtomicBool::new(true),
            snapshot_ticks: AtomicU32::new(0),
        }
    }

    pub(super) fn update_network(&self, dns_upstreams: &[IpAddr], ipv6_enabled: bool) {
        self.ipv6_enabled.store(ipv6_enabled, Ordering::Relaxed);
        self.dns.set_upstreams(dns_upstreams, ipv6_enabled);
    }

    pub(super) fn ipv6_enabled(&self) -> bool {
        self.ipv6_enabled.load(Ordering::Relaxed)
    }

    pub(super) fn evict_epoch(&self) -> u64 {
        self.pool.evict_epoch()
    }

    pub(super) fn tun_addrs(&self) -> (Ipv4Addr, Ipv6Cidr) {
        (self.pool.tun_ipv4_addr(), self.pool.tun_ipv6_cidr())
    }

    pub(super) fn v4_broadcast(&self) -> Option<Ipv4Addr> {
        self.v4_broadcast
    }

    pub(super) fn sweep(&self) {
        let next = self
            .snapshot_ticks
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if next.is_multiple_of(consts::FAKE_IP_FLUSH_TICKS) {
            self.save_snapshot();
        }
    }

    pub(super) fn save_snapshot(&self) {
        if let Err(e) = self.pool.save_snapshot() {
            log::warn!("failed to flush Fake-IP snapshot: {e}");
        }
    }

    #[cfg(test)]
    pub(super) fn pool(&self) -> &Arc<FakeIpPool> {
        &self.pool
    }

    pub(super) fn try_exchange_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.dns.try_exchange(query)
    }

    pub(super) async fn exchange_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.dns.exchange(query).await
    }

    pub(super) fn plan_tcp(&self, flow: FlowKey) -> RoutePlan {
        self.plan(Protocol::Tcp, flow)
    }

    pub(super) fn plan_udp(&self, flow: FlowKey) -> RoutePlan {
        self.plan(Protocol::Udp, flow)
    }

    pub(super) async fn resolve(&self, plan: RoutePlan) -> Route {
        match plan {
            RoutePlan::Ready(route) => route,
            RoutePlan::Pending(pending) => self.resolve_pending(pending).await,
        }
    }

    pub(super) async fn resolve_pending(&self, pending: PendingRoute) -> Route {
        let ipv6_enabled = self.ipv6_enabled.load(Ordering::Relaxed);
        let decision = match pending.sync_action {
            Some(act) => Some((act, None)),
            None => {
                self.rules
                    .match_with_dns(
                        pending.proto,
                        &pending.target.addr,
                        pending.prefer_v4,
                        ipv6_enabled,
                        &self.dns,
                    )
                    .await
            }
        };
        match decision {
            None => Route::Unresolved,
            Some((Action::Reject, _)) => Route::Reject,
            Some((Action::Drop, _)) => Route::Drop,
            Some((Action::Proxy, _)) if !self.has_proxy(pending.proto) => Route::Reject,
            Some((Action::Proxy, _)) => Route::Proxy(pending.target),
            Some((Action::Direct, chosen_ip)) => {
                match resolve_direct(
                    &self.dns,
                    &pending.target.addr,
                    chosen_ip,
                    pending.prefer_v4,
                    ipv6_enabled,
                )
                .await
                {
                    Ok(remote) => Route::Direct {
                        remote,
                        fake_dst: pending.target.fake_dst,
                    },
                    Err(_) => Route::Unresolved,
                }
            }
        }
    }

    fn plan(&self, proto: Protocol, flow: FlowKey) -> RoutePlan {
        let Some(target) = self.resolve_target(flow.dst) else {
            return RoutePlan::Ready(Route::Reject);
        };
        let sync_action = self.rules.match_sync(proto, &target.addr);
        match sync_action {
            Some(Action::Drop) => RoutePlan::Ready(Route::Drop),
            Some(Action::Reject) => RoutePlan::Ready(Route::Reject),
            Some(Action::Proxy) if !self.has_proxy(proto) => RoutePlan::Ready(Route::Reject),
            Some(Action::Proxy) => RoutePlan::Ready(Route::Proxy(target)),
            Some(Action::Direct) => match target.addr {
                Address::Socket(remote) => {
                    let remote = canonical_addr(remote);
                    if !self.ipv6_enabled.load(Ordering::Relaxed)
                        && remote.is_ipv6()
                        && !remote.ip().is_loopback()
                    {
                        RoutePlan::Ready(Route::Reject)
                    } else {
                        RoutePlan::Ready(Route::Direct {
                            remote,
                            fake_dst: target.fake_dst,
                        })
                    }
                }
                Address::Domain(..) => RoutePlan::Pending(PendingRoute {
                    proto,
                    target,
                    sync_action,
                    prefer_v4: flow.src.is_ipv4(),
                }),
            },
            None => RoutePlan::Pending(PendingRoute {
                proto,
                target,
                sync_action: None,
                prefer_v4: flow.src.is_ipv4(),
            }),
        }
    }

    fn resolve_target(&self, dst: SocketAddr) -> Option<Target> {
        if self.pool.contains(dst.ip()) {
            let domain = self.pool.lookup(dst.ip())?;
            Some(Target {
                addr: Address::Domain(domain.to_string(), dst.port()),
                fake_dst: Some(dst),
            })
        } else {
            Some(Target {
                addr: Address::Socket(dst),
                fake_dst: None,
            })
        }
    }

    fn has_proxy(&self, proto: Protocol) -> bool {
        match proto {
            Protocol::Tcp => self.has_tcp_proxy,
            Protocol::Udp => self.has_udp_proxy,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use domain::base::iana::{Rcode, Rtype};
    use domain::base::{Message, MessageBuilder};
    use domain::rdata::{A, Aaaa};

    use super::*;
    use crate::net::{Connector, bind_udp};

    #[test]
    fn direct_fake_v6_falls_back_to_v4_when_ipv6_disabled() {
        awak::block_on(async {
            let dns_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = dns_sock.local_addr().unwrap();
            let _dns_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let Ok(msg) = Message::from_octets(&buf[..n]) else {
                        continue;
                    };
                    let Some(Ok(q)) = msg.question().next() else {
                        continue;
                    };
                    let mut ans = MessageBuilder::new_vec()
                        .start_answer(&msg, Rcode::NOERROR)
                        .unwrap();
                    let name = q.qname().to_string();
                    match q.qtype() {
                        Rtype::A if !name.contains("v6only") => ans
                            .push((q.qname(), 60, A::new(Ipv4Addr::LOCALHOST)))
                            .unwrap(),
                        Rtype::AAAA => {
                            let v6 = if name.contains("proxy") {
                                "2001:db8::1".parse().unwrap()
                            } else {
                                "2400:3200::1".parse().unwrap()
                            };
                            ans.push((q.qname(), 60, Aaaa::new(v6))).unwrap();
                        }
                        _ => {}
                    }
                    let _ = dns_sock.send_to(&ans.finish(), peer).await;
                }
            });

            let snap = std::env::temp_dir().join(format!(
                "rabbit_router_v6_fallback_{}.db",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&snap);
            let cfg = config::Tun {
                dns_upstream: dns_addr,
                fake_ip_snapshot: snap.clone(),
                rules: vec![
                    "IP-CIDR6,2400:3200::/32,DIRECT".to_owned(),
                    "DOMAIN,v6only.proxy.test,PROXY".to_owned(),
                    "FINAL,DIRECT".to_owned(),
                ],
                ..Default::default()
            };
            let pool = Arc::new(
                FakeIpPool::new(cfg.ipv4_cidr, cfg.ipv6_cidr, &[dns_addr.ip()], &snap).unwrap(),
            );
            let dns = Arc::new(dns::Engine::new(
                Arc::clone(&pool),
                Connector::direct(),
                dns_addr,
            ));
            let rules = rule::Engine::new(&cfg).unwrap();
            let router = Router::from_parts(Arc::clone(&pool), dns, rules, true, true);
            let fake_v6 = pool.allocate_v6("dual.direct.test").unwrap();
            let fake_v6_only_direct = pool.allocate_v6("v6only.direct.test").unwrap();
            let fake_v6_only_proxy = pool.allocate_v6("v6only.proxy.test").unwrap();

            router.update_network(&[], false);
            let src_v6 = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
                50000,
            );

            // 1. Even when `IP-CIDR6,2400:3200::/32,DIRECT` matches `AAAA`, `!ipv6_enabled`
            // must fall back to the resolved IPv4 address instead of dialing `2400:3200::1`.
            let flow = FlowKey {
                src: src_v6,
                dst: SocketAddr::new(IpAddr::V6(fake_v6), 8080),
            };
            let plan = router.plan_tcp(flow);
            let route = awak::time::timeout(Duration::from_secs(2), router.resolve(plan))
                .await
                .unwrap();

            match route {
                Route::Direct { remote, fake_dst } => {
                    assert_eq!(remote, SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)));
                    assert_eq!(fake_dst, Some(flow.dst));
                }
                _ => panic!("expected Route::Direct IPv4 fallback"),
            }

            // 2. IPv6-only domain under `DIRECT` fails fast as `Unresolved`, while `PROXY` still works.
            let v6_only_direct = router
                .resolve(router.plan_tcp(FlowKey {
                    src: src_v6,
                    dst: SocketAddr::new(IpAddr::V6(fake_v6_only_direct), 443),
                }))
                .await;
            assert!(matches!(v6_only_direct, Route::Unresolved));

            let v6_only_proxy = router
                .resolve(router.plan_tcp(FlowKey {
                    src: src_v6,
                    dst: SocketAddr::new(IpAddr::V6(fake_v6_only_proxy), 443),
                }))
                .await;
            assert!(matches!(v6_only_proxy, Route::Proxy(_)));

            // 3. Literal global IPv6 `DIRECT` target rejects synchronously without dialing.
            let literal_v6 = router.plan_tcp(FlowKey {
                src: src_v6,
                dst: "[2400:3200::99]:443".parse().unwrap(),
            });
            assert!(matches!(literal_v6, RoutePlan::Ready(Route::Reject)));

            let _ = std::fs::remove_file(&snap);
        });
    }
}
