use std::net::SocketAddr;
use std::sync::Arc;

use super::dns::{DnsEngine, FakeIpPool};
use super::packet::FlowKey;
use super::rule::{Action, Proto, RuleEngine, resolve_direct};
use crate::addr::Address;

#[derive(Clone)]
pub(super) struct Target {
    pub addr: Address,
    pub fake_dst: Option<SocketAddr>,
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
    proto: Proto,
    target: Target,
    sync_action: Option<Action>,
    prefer_v4: bool,
}

/// Pure L3/L4 routing policy, Fake-IP reverse lookup, and `:53` DNS engine shared by TCP and UDP.
pub(super) struct Router {
    pool: Arc<FakeIpPool>,
    dns: Arc<DnsEngine>,
    rules: RuleEngine,
    has_tcp_proxy: bool,
    has_udp_proxy: bool,
}

impl Router {
    pub(super) fn new(
        pool: Arc<FakeIpPool>,
        dns: Arc<DnsEngine>,
        rules: RuleEngine,
        has_tcp_proxy: bool,
        has_udp_proxy: bool,
    ) -> Self {
        Self {
            pool,
            dns,
            rules,
            has_tcp_proxy,
            has_udp_proxy,
        }
    }

    pub(super) async fn exchange_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.dns.exchange(query).await
    }

    pub(super) fn plan_tcp(&self, flow: FlowKey) -> RoutePlan {
        self.plan(Proto::Tcp, flow)
    }

    pub(super) fn plan_udp(&self, flow: FlowKey) -> RoutePlan {
        self.plan(Proto::Udp, flow)
    }

    pub(super) async fn resolve(&self, plan: RoutePlan) -> Route {
        match plan {
            RoutePlan::Ready(route) => route,
            RoutePlan::Pending(pending) => self.resolve_pending(pending).await,
        }
    }

    pub(super) async fn resolve_pending(&self, pending: PendingRoute) -> Route {
        let decision = match pending.sync_action {
            Some(act) => Some((act, None)),
            None => {
                self.rules
                    .match_with_dns(
                        pending.proto,
                        &pending.target.addr,
                        pending.prefer_v4,
                        &self.dns,
                    )
                    .await
            }
        };
        match decision {
            None => Route::Unresolved,
            Some((Action::Reject, _)) => Route::Reject,
            Some((Action::RejectDrop, _)) => Route::Drop,
            Some((Action::Proxy, _)) if !self.has_proxy(pending.proto) => Route::Reject,
            Some((Action::Proxy, _)) => Route::Proxy(pending.target),
            Some((Action::Direct, chosen_ip)) => {
                match resolve_direct(
                    &self.dns,
                    &pending.target.addr,
                    chosen_ip,
                    pending.prefer_v4,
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

    fn plan(&self, proto: Proto, flow: FlowKey) -> RoutePlan {
        let Some(target) = self.resolve_target(flow.dst) else {
            return RoutePlan::Ready(Route::Reject);
        };
        let sync_action = self.rules.match_sync(proto, &target.addr);
        match sync_action {
            Some(Action::RejectDrop) => RoutePlan::Ready(Route::Drop),
            Some(Action::Reject) => RoutePlan::Ready(Route::Reject),
            Some(Action::Proxy) if !self.has_proxy(proto) => RoutePlan::Ready(Route::Reject),
            Some(Action::Proxy) => RoutePlan::Ready(Route::Proxy(target)),
            Some(Action::Direct) => match target.addr {
                Address::Socket(remote) => RoutePlan::Ready(Route::Direct {
                    remote,
                    fake_dst: target.fake_dst,
                }),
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

    fn has_proxy(&self, proto: Proto) -> bool {
        match proto {
            Proto::Tcp => self.has_tcp_proxy,
            Proto::Udp => self.has_udp_proxy,
        }
    }
}
