mod domain;
mod geo;
mod parse;

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::str::FromStr;

use smoltcp::wire::IpCidr;

use domain::DomainSet;
pub(super) use domain::has_domain_suffix;
use geo::GeoDb;
use parse::Stmt;

use super::dns;
use crate::addr::Address;
use crate::config;
use crate::net::canonical_addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    Tcp,
    Udp,
}

impl FromStr for Protocol {
    type Err = io::Error;

    fn from_str(raw: &str) -> io::Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TCP" => Ok(Self::Tcp),
            "UDP" => Ok(Self::Udp),
            _ => Err(invalid_input(format!(
                "unsupported PROTOCOL {raw:?} (expected TCP or UDP)"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Proxy,
    Direct,
    /// TCP: immediate `RST`; UDP: `ICMP Destination Port Unreachable`.
    Reject,
    /// Silent packet drop without any TCP/ICMP control reply.
    Drop,
}

impl FromStr for Action {
    type Err = io::Error;

    fn from_str(raw: &str) -> io::Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "PROXY" => Ok(Self::Proxy),
            "DIRECT" => Ok(Self::Direct),
            "REJECT" | "REJECT-NO-DROP" => Ok(Self::Reject),
            "REJECT-DROP" => Ok(Self::Drop),
            _ => Err(invalid_input(format!("unsupported action {raw:?}"))),
        }
    }
}

/// L3/L4 rule engine for TUN traffic routing.
pub(super) struct Engine {
    rules: Box<[(Matcher, Action)]>,
    final_action: Action,
    dns_failed_fallback: bool,
    geo: GeoDb,
}

impl Engine {
    pub(super) fn new(tun: &config::Tun) -> io::Result<Self> {
        let mut pre_rules = Vec::new();
        let mut normal_rules = Vec::new();
        let mut final_action = Action::Proxy;
        let mut dns_failed_fallback = false;
        let mut seen_final = false;

        for raw_line in &tun.rules {
            let Some(stmt) = parse::parse_line(raw_line, &tun.base_dir)
                .map_err(|e| invalid_input(format!("invalid rule `{raw_line}`: {e}")))?
            else {
                continue;
            };
            if seen_final {
                return Err(invalid_input(format!(
                    "invalid rule `{raw_line}`: unreachable rule after FINAL"
                )));
            }
            match stmt {
                Stmt::Final { action, dns_failed } => {
                    final_action = action;
                    dns_failed_fallback = dns_failed;
                    seen_final = true;
                }
                Stmt::Rule {
                    matcher,
                    action,
                    pre_matching,
                } => {
                    if pre_matching && matches!(action, Action::Reject | Action::Drop) {
                        pre_rules.push((matcher, action));
                    } else {
                        normal_rules.push((matcher, action));
                    }
                }
            }
        }

        pre_rules.extend(normal_rules);
        let need_country = pre_rules
            .iter()
            .any(|(m, _)| m.any(&|x| matches!(x, Matcher::GeoIp { .. })));
        let need_asn = pre_rules
            .iter()
            .any(|(m, _)| m.any(&|x| matches!(x, Matcher::IpAsn { .. })));
        let geo = GeoDb::open(
            tun.geoip_db.as_deref(),
            tun.asn_db.as_deref(),
            need_country,
            need_asn,
        )?;

        Ok(Self {
            rules: pre_rules.into_boxed_slice(),
            final_action,
            dns_failed_fallback,
            geo,
        })
    }

    pub(super) fn match_sync(&self, proto: Protocol, target: &Address) -> Option<Action> {
        let (host, ip) = parse_target(target)?;
        let ctx = MatchContext {
            proto,
            port: target.port(),
            host: host.as_deref(),
            ip,
            resolved: None,
        };
        for (matcher, action) in &self.rules {
            match matcher.eval(&self.geo, &ctx) {
                Verdict::Match(_) => return Some(*action),
                Verdict::Miss => {}
                Verdict::NeedDns => return None,
            }
        }
        Some(self.final_action)
    }

    pub(super) async fn match_with_dns(
        &self,
        proto: Protocol,
        target: &Address,
        prefer_v4: bool,
        ipv6_enabled: bool,
        dns: &dns::Engine,
    ) -> Option<(Action, Option<IpAddr>)> {
        let (Some(host), None) = parse_target(target)? else {
            return None;
        };
        let res = dns.resolve_real(&host).await;
        self.finish_with_resolved(
            proto,
            &host,
            target.port(),
            prefer_v4,
            ipv6_enabled,
            res.as_deref(),
        )
    }

    fn finish_with_resolved<E: fmt::Display>(
        &self,
        proto: Protocol,
        norm_host: &str,
        port: u16,
        prefer_v4: bool,
        ipv6_enabled: bool,
        res: Result<&[IpAddr], E>,
    ) -> Option<(Action, Option<IpAddr>)> {
        let resolved = match res {
            Ok(ips) => match ResolvedIps::from_slice(ips, prefer_v4 || !ipv6_enabled) {
                Some(r) => r,
                None => {
                    return self
                        .dns_failed_fallback
                        .then_some((self.final_action, None));
                }
            },
            Err(e) => {
                log::debug!("rule DNS resolution failed for {norm_host}: {e}");
                return self
                    .dns_failed_fallback
                    .then_some((self.final_action, None));
            }
        };

        let ctx = MatchContext {
            proto,
            port,
            host: Some(norm_host),
            ip: None,
            resolved: Some(resolved),
        };
        for (matcher, action) in &self.rules {
            if let Verdict::Match(rule_ip) = matcher.eval(&self.geo, &ctx) {
                let chosen = rule_ip
                    .filter(|ip| ipv6_enabled || ip.is_ipv4())
                    .unwrap_or(resolved.primary);
                return Some((*action, Some(chosen)));
            }
        }
        Some((self.final_action, Some(resolved.primary)))
    }
}

pub(super) async fn resolve_direct(
    dns: &dns::Engine,
    target: &Address,
    chosen_ip: Option<IpAddr>,
    prefer_v4: bool,
    ipv6_enabled: bool,
) -> io::Result<SocketAddr> {
    let check_v6 = |sa: SocketAddr| -> io::Result<SocketAddr> {
        let sa = canonical_addr(sa);
        if !ipv6_enabled && sa.is_ipv6() && !sa.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "IPv6 outbound is disabled on current physical network",
            ));
        }
        Ok(sa)
    };

    match (target, chosen_ip) {
        (Address::Socket(sa), _) => check_v6(*sa),
        (Address::Domain(_, port), Some(ip)) => check_v6(SocketAddr::new(ip, *port)),
        (Address::Domain(host, port), None) => {
            let ips = dns.resolve_real(host).await?;
            let resolved = ResolvedIps::from_slice(&ips, prefer_v4 || !ipv6_enabled)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "empty DNS"))?;
            check_v6(SocketAddr::new(resolved.primary, *port))
        }
    }
}

enum Matcher {
    DomainExact(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainWildcard(String),
    DomainSet(DomainSet),
    IpCidr {
        cidr: IpCidr,
        no_resolve: bool,
    },
    GeoIp {
        country: [u8; 2],
        no_resolve: bool,
    },
    IpAsn {
        asn: u32,
        no_resolve: bool,
    },
    DstPort(RangeInclusive<u16>),
    Protocol(Protocol),
    And(Box<[Matcher]>),
    Or(Box<[Matcher]>),
    Not(Box<Matcher>),
    RuleSet {
        domains: DomainSet,
        rules: Box<[Matcher]>,
    },
}

impl Matcher {
    fn any(&self, pred: &impl Fn(&Self) -> bool) -> bool {
        pred(self)
            || match self {
                Self::And(subs) | Self::Or(subs) | Self::RuleSet { rules: subs, .. } => {
                    subs.iter().any(|s| s.any(pred))
                }
                Self::Not(sub) => sub.any(pred),
                _ => false,
            }
    }

    fn eval(&self, geo: &GeoDb, ctx: &MatchContext<'_>) -> Verdict {
        match self {
            Self::DomainExact(d) => Verdict::from_bool(ctx.host == Some(d.as_str())),
            Self::DomainSuffix(s) => {
                Verdict::from_bool(ctx.host.is_some_and(|h| domain::has_domain_suffix(h, s)))
            }
            Self::DomainKeyword(k) => {
                Verdict::from_bool(ctx.host.is_some_and(|h| h.contains(k.as_str())))
            }
            Self::DomainWildcard(w) => Verdict::from_bool(
                ctx.host
                    .is_some_and(|h| domain::wildcard_match(w.as_bytes(), h.as_bytes())),
            ),
            Self::DomainSet(set) => Verdict::from_bool(ctx.host.is_some_and(|h| set.matches(h))),
            Self::DstPort(range) => Verdict::from_bool(range.contains(&ctx.port)),
            Self::Protocol(expected) => Verdict::from_bool(ctx.proto == *expected),
            Self::IpCidr { cidr, no_resolve } => ctx.eval_ip(
                *no_resolve,
                |ip| cidr_contains(*cidr, ip),
                |res| match *cidr {
                    IpCidr::Ipv4(c4) => res.v4.filter(|v4| c4.contains_addr(v4)).map(IpAddr::V4),
                    IpCidr::Ipv6(c6) => res.v6.filter(|v6| c6.contains_addr(v6)).map(IpAddr::V6),
                },
            ),
            Self::GeoIp {
                country,
                no_resolve,
            } => ctx.eval_ip(
                *no_resolve,
                |ip| geo.matches_country(ip, *country),
                |res| {
                    geo.matches_country(res.primary, *country)
                        .then_some(res.primary)
                },
            ),
            Self::IpAsn { asn, no_resolve } => ctx.eval_ip(
                *no_resolve,
                |ip| geo.matches_asn(ip, *asn),
                |res| geo.matches_asn(res.primary, *asn).then_some(res.primary),
            ),
            Self::And(subs) => eval_all(subs, geo, ctx),
            Self::Or(subs) => eval_any(subs, geo, ctx),
            Self::Not(sub) => match sub.eval(geo, ctx) {
                Verdict::Match(_) => Verdict::Miss,
                Verdict::Miss => Verdict::Match(None),
                Verdict::NeedDns => Verdict::NeedDns,
            },
            Self::RuleSet { domains, rules } => {
                if ctx.host.is_some_and(|h| domains.matches(h)) {
                    return Verdict::Match(None);
                }
                eval_any(rules, geo, ctx)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Verdict {
    Match(Option<IpAddr>),
    Miss,
    NeedDns,
}

impl Verdict {
    fn from_bool(matched: bool) -> Self {
        if matched {
            Self::Match(None)
        } else {
            Self::Miss
        }
    }
}

struct MatchContext<'a> {
    proto: Protocol,
    port: u16,
    host: Option<&'a str>,
    ip: Option<IpAddr>,
    resolved: Option<ResolvedIps>,
}

impl MatchContext<'_> {
    fn eval_ip(
        &self,
        no_resolve: bool,
        check_literal: impl FnOnce(IpAddr) -> bool,
        check_resolved: impl FnOnce(ResolvedIps) -> Option<IpAddr>,
    ) -> Verdict {
        if let Some(ip) = self.ip {
            return Verdict::from_bool(check_literal(ip));
        }
        if no_resolve {
            return Verdict::Miss;
        }
        match self.resolved {
            None => Verdict::NeedDns,
            Some(res) => check_resolved(res).map_or(Verdict::Miss, |ip| Verdict::Match(Some(ip))),
        }
    }
}

#[derive(Clone, Copy)]
struct ResolvedIps {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    primary: IpAddr,
}

impl ResolvedIps {
    fn from_slice(ips: &[IpAddr], prefer_v4: bool) -> Option<Self> {
        let mut v4 = None;
        let mut v6 = None;
        for &raw in ips {
            match raw.to_canonical() {
                IpAddr::V4(a) if v4.is_none() => v4 = Some(a),
                IpAddr::V6(a) if v6.is_none() => v6 = Some(a),
                _ => {}
            }
            if v4.is_some() && v6.is_some() {
                break;
            }
        }
        let primary = match (prefer_v4, v4, v6) {
            (true, Some(a), _) | (false, Some(a), None) => IpAddr::V4(a),
            (_, _, Some(a)) => IpAddr::V6(a),
            (_, None, None) => return None,
        };
        Some(Self { v4, v6, primary })
    }
}

fn eval_any(subs: &[Matcher], geo: &GeoDb, ctx: &MatchContext<'_>) -> Verdict {
    let mut need_dns = false;
    for sub in subs {
        match sub.eval(geo, ctx) {
            matched @ Verdict::Match(_) => return matched,
            Verdict::Miss => {}
            Verdict::NeedDns => need_dns = true,
        }
    }
    if need_dns {
        Verdict::NeedDns
    } else {
        Verdict::Miss
    }
}

fn eval_all(subs: &[Matcher], geo: &GeoDb, ctx: &MatchContext<'_>) -> Verdict {
    let mut need_dns = false;
    let mut matched_ip = None;
    for sub in subs {
        match sub.eval(geo, ctx) {
            Verdict::Miss => return Verdict::Miss,
            Verdict::NeedDns => need_dns = true,
            Verdict::Match(ip) => {
                if matched_ip.is_none() {
                    matched_ip = ip;
                }
            }
        }
    }
    if need_dns {
        Verdict::NeedDns
    } else {
        Verdict::Match(matched_ip)
    }
}

fn cidr_contains(cidr: IpCidr, ip: IpAddr) -> bool {
    match (cidr, ip.to_canonical()) {
        (IpCidr::Ipv4(c4), IpAddr::V4(v4)) => c4.contains_addr(&v4),
        (IpCidr::Ipv6(c6), IpAddr::V6(v6)) => c6.contains_addr(&v6),
        _ => false,
    }
}

fn parse_target(target: &Address) -> Option<(Option<Cow<'_, str>>, Option<IpAddr>)> {
    match target {
        Address::Socket(sa) => Some((None, Some(sa.ip().to_canonical()))),
        Address::Domain(raw, _) => {
            let s = raw.trim().trim_end_matches('.');
            if s.is_empty() {
                return None;
            }
            if let Ok(ip) = s.parse::<IpAddr>() {
                return Some((None, Some(ip.to_canonical())));
            }
            let host = if s.bytes().all(|b| !b.is_ascii_uppercase()) {
                Cow::Borrowed(s)
            } else {
                Cow::Owned(s.to_ascii_lowercase())
            };
            Some((Some(host), None))
        }
    }
}

fn invalid_input(msg: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;

    use super::geo::tests::{TempDir, write_asn_db, write_country_db};
    use super::*;

    fn build_engine(rules: &[&str], geoip_db: Option<&Path>, asn_db: Option<&Path>) -> Engine {
        Engine::new(&config::Tun {
            rules: rules.iter().map(|s| (*s).to_owned()).collect(),
            geoip_db: geoip_db.map(Path::to_path_buf),
            asn_db: asn_db.map(Path::to_path_buf),
            ..config::Tun::default()
        })
        .unwrap()
    }

    fn eval(
        engine: &Engine,
        target: Address,
        proto: Protocol,
        prefer_v4: bool,
        resolve: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>,
    ) -> Option<(Action, Option<IpAddr>)> {
        eval_with_v6(engine, target, proto, prefer_v4, true, resolve)
    }

    fn eval_with_v6(
        engine: &Engine,
        target: Address,
        proto: Protocol,
        prefer_v4: bool,
        ipv6_enabled: bool,
        resolve: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>,
    ) -> Option<(Action, Option<IpAddr>)> {
        if let Some(act) = engine.match_sync(proto, &target) {
            return Some((act, None));
        }
        let (Some(host), None) = parse_target(&target)? else {
            return None;
        };
        let res = resolve(&host);
        engine.finish_with_resolved(
            proto,
            &host,
            target.port(),
            prefer_v4,
            ipv6_enabled,
            res.as_deref(),
        )
    }

    #[test]
    fn inline_compound_short_circuit_and_pre_matching() {
        let engine = build_engine(
            &[
                "DOMAIN,exact.example.com,PROXY // inline comment # with hash",
                "DOMAIN-SUFFIX,suffix.org,DIRECT",
                "DOMAIN-KEYWORD,tracker,REJECT",
                "DOMAIN-WILDCARD,*.*.cdn-?.example.net,PROXY",
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                "AND,((PROTOCOL,UDP),(DST-PORT,443)),REJECT-NO-DROP,pre-matching",
                "AND,((NOT,((DOMAIN-SUFFIX,internal.corp))),(OR,((DST-PORT,80),(DEST-PORT,8000-8080)))),PROXY",
                "DOMAIN,drop.example.com,REJECT-DROP",
                "FINAL,DIRECT",
            ],
            None,
            None,
        );

        let dom = |h: &str, p| Address::Domain(h.into(), p);
        let sync = |addr, proto| eval(&engine, addr, proto, true, |_| unreachable!());

        assert_eq!(
            sync(dom("exact.example.com", 443), Protocol::Udp),
            Some((Action::Reject, None))
        );
        assert_eq!(
            sync(dom("EXACT.Example.Com.", 443), Protocol::Tcp),
            Some((Action::Proxy, None))
        );
        assert_eq!(
            sync(dom("a.suffix.org", 443), Protocol::Tcp),
            Some((Action::Direct, None))
        );
        assert_eq!(
            sync(dom("edge.img.cdn-a.example.net", 443), Protocol::Tcp),
            Some((Action::Proxy, None))
        );
        assert_eq!(
            sync(dom("app.external.corp", 8042), Protocol::Tcp),
            Some((Action::Proxy, None))
        );
        assert_eq!(
            sync(dom("drop.example.com", 443), Protocol::Tcp),
            Some((Action::Drop, None))
        );

        let mapped = Address::Socket(("::ffff:10.1.2.3".parse::<IpAddr>().unwrap(), 443).into());
        assert_eq!(sync(mapped, Protocol::Tcp), Some((Action::Direct, None)));

        let short_engine = build_engine(
            &[
                "AND,((DST-PORT,8443),(IP-CIDR,10.0.0.0/8)),DIRECT",
                "OR,((PROTOCOL,TCP),(IP-CIDR,192.168.0.0/16)),PROXY",
                "FINAL,DIRECT",
            ],
            None,
            None,
        );
        let resolves = Cell::new(0usize);
        let out = eval(
            &short_engine,
            dom("lazy.example", 443),
            Protocol::Tcp,
            true,
            |_| {
                resolves.set(resolves.get() + 1);
                Ok(vec!["1.1.1.1".parse().unwrap()])
            },
        );
        assert_eq!(out, Some((Action::Proxy, None)));
        assert_eq!(resolves.get(), 0);

        assert!(
            Engine::new(&config::Tun {
                rules: vec!["FINAL,PROXY".into(), "DOMAIN,a.com,DIRECT".into()],
                ..config::Tun::default()
            })
            .is_err()
        );
    }

    #[test]
    fn sets_geoip_asn_dual_stack_and_dns_failed() {
        let tmp = TempDir::new("engine");
        let country_db = tmp.0.join("Country.mmdb");
        let asn_db = tmp.0.join("ASN.mmdb");

        fs::write(
            tmp.0.join("domains.txt"),
            "exact-set.com\n.suffix-set.org\n+.plus.io\n",
        )
        .unwrap();
        fs::write(
            tmp.0.join("mixed.list"),
            "DOMAIN,in-rs.com\nDOMAIN-SUFFIX,rs.net,extended-matching\nUSER-AGENT,Foo*\n172.16.0.0/12\n",
        )
        .unwrap();
        write_country_db(
            &country_db,
            &[
                ("223.5.5.0".parse().unwrap(), 24, "CN"),
                ("2400:3200::".parse().unwrap(), 32, "CN"),
            ],
        );
        write_asn_db(&asn_db, &[("1.1.1.0".parse().unwrap(), 24, 13335)]);

        let engine = Engine::new(&config::Tun {
            rules: vec![
                "DOMAIN-SET,domains.txt,DIRECT".into(),
                "RULE-SET,mixed.list,DIRECT,no-resolve".into(),
                "IP-CIDR6,2001:db8:abcd::/48,DIRECT".into(),
                "GEOIP,CN,DIRECT".into(),
                "IP-ASN,AS13335,DIRECT".into(),
                "FINAL,PROXY".into(),
            ],
            geoip_db: Some(country_db.clone()),
            asn_db: Some(asn_db),
            base_dir: tmp.0.clone(),
            ..config::Tun::default()
        })
        .unwrap();

        let dom = |h: &str| Address::Domain(h.into(), 443);
        assert_eq!(
            eval(
                &engine,
                dom("sub.suffix-set.org"),
                Protocol::Tcp,
                true,
                |_| unreachable!()
            ),
            Some((Action::Direct, None))
        );
        assert_eq!(
            eval(
                &engine,
                dom("api.rs.net"),
                Protocol::Tcp,
                true,
                |_| unreachable!()
            ),
            Some((Action::Direct, None))
        );
        assert_eq!(
            eval(&engine, dom("dual.example"), Protocol::Tcp, true, |_| Ok(
                vec![
                    "8.8.8.8".parse().unwrap(),
                    "2001:db8:abcd::9".parse().unwrap(),
                ]
            )),
            Some((Action::Direct, Some("2001:db8:abcd::9".parse().unwrap())))
        );
        assert_eq!(
            eval(&engine, dom("cn.example"), Protocol::Tcp, false, |_| Ok(
                vec![
                    "223.5.5.5".parse().unwrap(),
                    "2400:3200::1".parse().unwrap(),
                ]
            )),
            Some((Action::Direct, Some("2400:3200::1".parse().unwrap())))
        );
        // Without IPv6 outbound, even `prefer_v4 == false` falls back to IPv4 for `DIRECT`.
        assert_eq!(
            eval_with_v6(
                &engine,
                dom("cn.example"),
                Protocol::Tcp,
                false,
                false,
                |_| {
                    Ok(vec![
                        "223.5.5.5".parse().unwrap(),
                        "2400:3200::1".parse().unwrap(),
                    ])
                }
            ),
            Some((Action::Direct, Some("223.5.5.5".parse().unwrap())))
        );
        assert_eq!(
            eval(&engine, dom("cf.example"), Protocol::Tcp, true, |_| Ok(
                vec!["1.1.1.1".parse().unwrap()]
            )),
            Some((Action::Direct, Some("1.1.1.1".parse().unwrap())))
        );
        assert_eq!(
            eval(&engine, dom("nx.example"), Protocol::Tcp, true, |_| Err(
                io::Error::other("nx")
            )),
            None
        );

        let fallback = build_engine(
            &["GEOIP,CN,DIRECT", "FINAL,PROXY,dns-failed"],
            Some(&country_db),
            None,
        );
        assert_eq!(
            eval(&fallback, dom("nx.example"), Protocol::Tcp, true, |_| Err(
                io::Error::other("nx")
            )),
            Some((Action::Proxy, None))
        );
    }
}
