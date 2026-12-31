mod fake_ip;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use dns_resolver::{ResolvConf, Resolver, ServerConf, Transport};
use domain::base::Ttl;
use domain::base::iana::{Class, Opcode, Rcode, Rtype};
use domain::base::message::Message;
use domain::base::message_builder::{AdditionalBuilder, MessageBuilder};
use domain::base::name::{Name, ToName};
use domain::base::question::Question;
use domain::base::rdata::ComposeRecordData;
use domain::rdata::{A, Aaaa, Ptr};

use super::rule::has_domain_suffix;
use crate::consts;
use crate::net::{Connector, canonical_addr};
pub(super) use fake_ip::FakeIpPool;

/// Transport-agnostic Fake-IP DNS engine serving both UDP `:53` and virtual-DNS TCP `:53`.
pub(super) struct Engine {
    pool: Arc<FakeIpPool>,
    always_real_ip: Vec<DomainPattern>,
    connector: Connector,
    fallback: SocketAddr,
    upstream: Mutex<(Vec<SocketAddr>, Resolver<Connector>)>,
}

impl Engine {
    pub(super) fn new(pool: Arc<FakeIpPool>, connector: Connector, upstream: SocketAddr) -> Self {
        let fallback = canonical_addr(upstream);
        let always_real_ip = consts::DNS_ALWAYS_REAL_IP
            .iter()
            .filter_map(|r| DomainPattern::parse(r))
            .collect();
        let servers = vec![fallback];
        let resolver = Self::build_resolver(&servers, &connector);
        Self {
            pool,
            always_real_ip,
            connector,
            fallback,
            upstream: Mutex::new((servers, resolver)),
        }
    }

    pub(super) async fn resolve_real(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let resolver = self.upstream.lock().unwrap().1.clone();
        let ips = resolver.lookup_host(host).await?;
        let valid: Vec<IpAddr> = ips
            .into_iter()
            .map(|ip| ip.to_canonical())
            .filter(|&ip| !self.pool.contains(ip) && !ip.is_unspecified())
            .collect();
        if valid.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no usable real IP resolved for {host}"),
            ));
        }
        Ok(valid)
    }

    /// Updates physical DHCP/system DNS servers (filtering unusable addresses, our own
    /// Fake-IP range, and IPv6 servers when `ipv6_enabled` is false) while retaining `fallback`
    /// at the tail.
    pub(super) fn set_upstreams(&self, ips: &[IpAddr], ipv6_enabled: bool) {
        let mut next = Vec::with_capacity(ips.len() + 1);
        for &raw in ips {
            let ip = raw.to_canonical();
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (!ipv6_enabled && ip.is_ipv6())
                || self.pool.contains(ip)
                || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
            {
                continue;
            }
            let addr = SocketAddr::new(ip, 53);
            if !next.contains(&addr) {
                next.push(addr);
            }
        }
        if (ipv6_enabled || self.fallback.is_ipv4() || next.is_empty())
            && !next.contains(&self.fallback)
        {
            next.push(self.fallback);
        }

        let mut state = self.upstream.lock().unwrap();
        if state.0 != next {
            let resolver = Self::build_resolver(&next, &self.connector);
            *state = (next, resolver);
        } else {
            state.1.clear_cache();
        }
    }

    fn build_resolver(servers: &[SocketAddr], connector: &Connector) -> Resolver<Connector> {
        let mut conf = ResolvConf::new();
        conf.options.timeout = consts::DNS_UPSTREAM_TIMEOUT;
        conf.options.attempts = 1;
        for &addr in servers {
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            conf.servers.push(ServerConf::new(addr, Transport::Tcp));
        }
        conf.finalize();
        Resolver::from_conf(conf).with_connector(connector.clone())
    }

    /// Synthesizes a DNS wire response synchronously when no upstream I/O is needed.
    pub(super) fn try_exchange(&self, req_bytes: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_octets(req_bytes).ok()?;
        let hdr = req.header();
        if hdr.qr() {
            return None;
        }

        let id = hdr.id();
        let opcode = hdr.opcode();
        let rd = hdr.rd();
        if opcode != Opcode::QUERY {
            return Some(Reply::header_only(id, opcode, rd, Rcode::NOTIMP));
        }
        if req.header_counts().qdcount() != 1 {
            return Some(Reply::header_only(id, opcode, rd, Rcode::FORMERR));
        }
        let Some(question) = req.first_question() else {
            return Some(Reply::header_only(id, opcode, rd, Rcode::FORMERR));
        };

        let reply = Reply {
            id,
            rd,
            cd: hdr.cd(),
            has_edns: req.opt().is_some(),
            question,
        };
        if question.qclass() != Class::IN {
            return Some(reply.empty(Rcode::REFUSED));
        }
        let Some(host) = Self::lower_qname(question.qname()) else {
            return Some(reply.empty(Rcode::NXDOMAIN));
        };

        self.synthesize(&host, question.qtype(), reply)
    }

    /// Processes a raw DNS wire query and returns the wire response, or `None` if the
    /// packet should be silently dropped (truncated `< 12`-byte garbage or `QR=1` response).
    pub(super) async fn exchange(&self, req_bytes: &[u8]) -> Option<Vec<u8>> {
        if let Some(resp) = self.try_exchange(req_bytes) {
            return Some(resp);
        }
        let req = Message::from_octets(req_bytes).ok()?;
        let hdr = req.header();
        if hdr.qr() {
            return None;
        }
        let question = req.first_question()?;
        let reply = Reply {
            id: hdr.id(),
            rd: hdr.rd(),
            cd: hdr.cd(),
            has_edns: req.opt().is_some(),
            question,
        };
        Some(self.query_upstream(reply).await)
    }

    /// Attempts 0ms local synthesis, returning `None` when the query must be forwarded upstream.
    fn synthesize<N: ToName + Copy>(
        &self,
        host: &str,
        qtype: Rtype,
        reply: Reply<N>,
    ) -> Option<Vec<u8>> {
        if host.is_empty() {
            return matches!(qtype, Rtype::A | Rtype::AAAA | Rtype::SVCB | Rtype::HTTPS)
                .then(|| reply.empty(Rcode::NOERROR));
        }

        // RFC 6761 §6.3: `localhost` / `*.localhost` always resolves to loopback locally.
        if has_domain_suffix(host, "localhost") {
            return Some(match qtype {
                Rtype::A => reply.record(consts::DNS_LOCAL_TTL_SECS, A::new(Ipv4Addr::LOCALHOST)),
                Rtype::AAAA => {
                    reply.record(consts::DNS_LOCAL_TTL_SECS, Aaaa::new(Ipv6Addr::LOCALHOST))
                }
                _ => reply.empty(Rcode::NOERROR),
            });
        }

        // RFC 6761 §6.4 `.invalid` and RFC 9462 `resolver.arpa` (DDR): block locally so
        // macOS 14+ never upgrades to upstream DoH/DoT and bypasses `:53` interception.
        if has_domain_suffix(host, "invalid") || has_domain_suffix(host, "resolver.arpa") {
            return Some(reply.empty(Rcode::NXDOMAIN));
        }

        // Fake-IP reverse lookups (`*.in-addr.arpa` and `*.ip6.arpa`).
        if let Some(ip) = Self::parse_reverse_arpa(host)
            && self.pool.contains(ip)
        {
            return Some(match self.pool.peek(ip) {
                Some(domain) if qtype == Rtype::PTR => {
                    reply.ptr(&domain, consts::DNS_FAKE_IP_TTL_SECS)
                }
                Some(_) => reply.empty(Rcode::NOERROR),
                None => reply.empty(Rcode::NXDOMAIN),
            });
        }

        // Dual-stack Fake-IP tunnel: suppress SVCB/HTTPS (`ipv4hint`/`ipv6hint`) for all
        // domains, and allocate a paired Fake-IP for `A` / `AAAA` unless matched by `always_real_ip`.
        match qtype {
            Rtype::SVCB | Rtype::HTTPS => Some(reply.empty(Rcode::NOERROR)),
            Rtype::A | Rtype::AAAA if !self.always_real_ip.iter().any(|r| r.matches(host)) => {
                if qtype == Rtype::A {
                    self.pool
                        .allocate_v4(host)
                        .map(|ip| reply.record(consts::DNS_FAKE_IP_TTL_SECS, A::new(ip)))
                } else {
                    self.pool
                        .allocate_v6(host)
                        .map(|ip| reply.record(consts::DNS_FAKE_IP_TTL_SECS, Aaaa::new(ip)))
                }
            }
            _ => None,
        }
    }

    async fn query_upstream<N: ToName + Copy>(&self, reply: Reply<N>) -> Vec<u8> {
        let resolver = self.upstream.lock().unwrap().1.clone();
        match resolver.query(reply.question).await {
            Ok(ans) => {
                let mut wire = ans.as_slice().to_vec();
                if wire.len() >= 2 {
                    wire[..2].copy_from_slice(&reply.id.to_be_bytes());
                }
                wire
            }
            Err(_) => reply.empty(Rcode::SERVFAIL),
        }
    }

    fn lower_qname(qname: &impl ToName) -> Option<String> {
        let mut host = String::new();
        for label in qname.iter_labels() {
            let bytes = label.as_slice();
            if bytes.is_empty() {
                break;
            }
            let s = std::str::from_utf8(bytes).ok()?;
            if !s.is_ascii() || s.contains('.') {
                return None;
            }
            if !host.is_empty() {
                host.push('.');
            }
            host.push_str(s);
        }
        if host.len() > 253 {
            return None;
        }
        host.make_ascii_lowercase();
        Some(host)
    }

    fn parse_reverse_arpa(host: &str) -> Option<IpAddr> {
        if let Some(body) = host.strip_suffix(".in-addr.arpa") {
            let mut octets = [0u8; 4];
            let mut parts = body.rsplit('.');
            for slot in &mut octets {
                *slot = parts.next()?.parse().ok()?;
            }
            return parts
                .next()
                .is_none()
                .then(|| IpAddr::V4(Ipv4Addr::from(octets)));
        }
        let body = host.strip_suffix(".ip6.arpa")?;
        let mut bits = 0u128;
        let mut count = 0usize;
        for label in body.rsplit('.') {
            if label.len() != 1 || count == 32 {
                return None;
            }
            let val = u8::from_str_radix(label, 16).ok()?;
            bits = (bits << 4) | u128::from(val);
            count += 1;
        }
        (count == 32).then(|| IpAddr::V6(Ipv6Addr::from_bits(bits)))
    }
}

#[derive(Clone, Copy)]
struct Reply<N> {
    id: u16,
    rd: bool,
    cd: bool,
    has_edns: bool,
    question: Question<N>,
}

impl Reply<()> {
    fn header_only(id: u16, opcode: Opcode, rd: bool, rcode: Rcode) -> Vec<u8> {
        let mut builder = MessageBuilder::new_vec();
        let hdr = builder.header_mut();
        hdr.set_id(id);
        hdr.set_opcode(opcode);
        hdr.set_qr(true);
        hdr.set_rd(rd);
        hdr.set_ra(true);
        hdr.set_rcode(rcode);
        builder.finish()
    }
}

impl<N: ToName + Copy> Reply<N> {
    fn header_builder(&self, rcode: Rcode) -> MessageBuilder<Vec<u8>> {
        let mut builder = MessageBuilder::new_vec();
        let hdr = builder.header_mut();
        hdr.set_id(self.id);
        hdr.set_opcode(Opcode::QUERY);
        hdr.set_qr(true);
        hdr.set_rd(self.rd);
        hdr.set_ra(true);
        hdr.set_cd(self.cd);
        hdr.set_rcode(rcode);
        builder
    }

    fn empty(&self, rcode: Rcode) -> Vec<u8> {
        let mut qb = self.header_builder(rcode).question();
        qb.push(self.question).expect("push question");
        self.finish(qb.additional())
    }

    fn record(&self, ttl: u32, rdata: impl ComposeRecordData) -> Vec<u8> {
        let mut qb = self.header_builder(Rcode::NOERROR).question();
        qb.push(self.question).expect("push question");
        let mut ab = qb.answer();
        ab.push((self.question.qname(), Class::IN, Ttl::from_secs(ttl), rdata))
            .expect("push answer record");
        self.finish(ab.additional())
    }

    fn ptr(&self, domain: &str, ttl: u32) -> Vec<u8> {
        let fqdn = format!("{}.", domain.trim_end_matches('.'));
        match Name::<Vec<u8>>::from_str(&fqdn) {
            Ok(target) => self.record(ttl, Ptr::new(target)),
            Err(_) => self.empty(Rcode::SERVFAIL),
        }
    }

    fn finish(&self, mut add: AdditionalBuilder<Vec<u8>>) -> Vec<u8> {
        if self.has_edns {
            add.opt(|opt| {
                opt.set_udp_payload_size(consts::DNS_EDNS_PAYLOAD_LEN);
                Ok(())
            })
            .expect("push OPT");
        }
        add.finish()
    }
}

/// Domain pattern supporting exact names, multi-label suffixes (`+.suffix`),
/// and single-`*` label wildcards (e.g. `"*"`, `"time*.apple.com"`, `"time.*.com"`).
struct DomainPattern {
    any_prefix: bool,
    labels: Vec<String>,
}

impl DomainPattern {
    fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        if norm == "+" {
            return Some(Self {
                any_prefix: true,
                labels: vec!["*".to_owned()],
            });
        }

        let (any_prefix, body) = if let Some(rest) = norm.strip_prefix("+.") {
            (true, rest)
        } else if let Some(rest) = norm.strip_prefix('.') {
            (true, rest)
        } else {
            (false, norm.as_str())
        };

        if body.is_empty()
            || body
                .split('.')
                .any(|l| l.is_empty() || l.matches('*').count() > 1)
        {
            return None;
        }
        let labels = body.split('.').map(str::to_owned).collect();
        Some(Self { any_prefix, labels })
    }

    /// Matches a normalized lowercase domain (without trailing dot), ignoring leading
    /// RFC 9460 / SRV underscore service labels (`_443._https.time.apple.com` -> `time.apple.com`).
    fn matches(&self, host: &str) -> bool {
        let host = Self::strip_underscore_prefix(host);
        if host.is_empty() {
            return false;
        }
        let mut host_labels = host.rsplit('.');
        for pat in self.labels.iter().rev() {
            let Some(actual) = host_labels.next() else {
                return false;
            };
            if !Self::label_matches(pat, actual) {
                return false;
            }
        }
        if self.any_prefix {
            host_labels.all(|l| !l.is_empty())
        } else {
            host_labels.next().is_none()
        }
    }

    fn strip_underscore_prefix(mut host: &str) -> &str {
        while host.starts_with('_') {
            if let Some((_, after)) = host.split_once('.')
                && !after.is_empty()
            {
                host = after;
            } else {
                break;
            }
        }
        host
    }

    fn label_matches(pat: &str, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        match pat.split_once('*') {
            None => pat == text,
            Some((prefix, suffix)) => {
                text.len() >= prefix.len() + suffix.len()
                    && text.starts_with(prefix)
                    && text.ends_with(suffix)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use awak::net::UdpSocket;
    use domain::rdata::Txt;
    use futures_util::{AsyncReadExt, AsyncWriteExt};
    use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

    use super::*;
    use crate::net::bind_tcp;

    fn make_test_engine(upstream: SocketAddr) -> (Engine, Arc<FakeIpPool>) {
        let v4_cidr: Ipv4Cidr = "198.18.0.0/15".parse().unwrap();
        let v6_cidr: Ipv6Cidr = "fc00::/18".parse().unwrap();
        let mut rnd = [0u8; 4];
        rand::fill(&mut rnd);
        let snap_path = std::env::temp_dir().join(format!(
            "rabbit_dns_test_{}_{:08x}.snapshot",
            std::process::id(),
            u32::from_ne_bytes(rnd)
        ));
        let pool = Arc::new(FakeIpPool::new(v4_cidr, v6_cidr, &[], snap_path).unwrap());
        let engine = Engine::new(Arc::clone(&pool), Connector::direct(), upstream);
        (engine, pool)
    }

    fn build_query(id: u16, name: &str, qtype: Rtype, qclass: Class, edns: bool) -> Vec<u8> {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(id);
        builder.header_mut().set_rd(true);
        builder.header_mut().set_ad(true);
        let qname = Name::<Vec<u8>>::from_str(name).unwrap();
        let mut qb = builder.question();
        qb.push((&qname, qtype, qclass)).unwrap();
        let mut add = qb.additional();
        if edns {
            add.opt(|opt| {
                opt.set_udp_payload_size(4096);
                Ok(())
            })
            .unwrap();
        }
        add.finish()
    }

    fn build_mock_reply<D: ComposeRecordData>(
        req_bytes: &[u8],
        tc: bool,
        record: Option<(D, u32)>,
    ) -> Vec<u8> {
        let req = Message::from_octets(req_bytes).unwrap();
        let q = req.first_question().unwrap();
        let mut b = MessageBuilder::new_vec();
        b.header_mut().set_id(req.header().id());
        b.header_mut().set_qr(true);
        b.header_mut().set_rd(true);
        b.header_mut().set_ra(true);
        b.header_mut().set_tc(tc);
        let mut qb = b.question();
        qb.push(q).unwrap();
        let mut ab = qb.answer();
        if let Some((rdata, ttl)) = record {
            ab.push((q.qname(), Class::IN, Ttl::from_secs(ttl), rdata))
                .unwrap();
        }
        ab.finish()
    }

    fn extract_first_a(resp: &[u8]) -> (Ipv4Addr, u32) {
        let msg = Message::from_octets(resp).unwrap();
        let rec = msg
            .answer()
            .unwrap()
            .limit_to::<A>()
            .next()
            .unwrap()
            .unwrap();
        (rec.data().addr(), rec.ttl().as_secs())
    }

    fn extract_first_aaaa(resp: &[u8]) -> (Ipv6Addr, u32) {
        let msg = Message::from_octets(resp).unwrap();
        let rec = msg
            .answer()
            .unwrap()
            .limit_to::<Aaaa>()
            .next()
            .unwrap()
            .unwrap();
        (rec.data().addr(), rec.ttl().as_secs())
    }

    fn parse_patterns(rules: &[&str]) -> Vec<DomainPattern> {
        rules
            .iter()
            .filter_map(|r| DomainPattern::parse(r))
            .collect()
    }

    fn matches_any(rules: &[DomainPattern], host: &str) -> bool {
        rules.iter().any(|r| r.matches(host))
    }

    #[test]
    fn domain_pattern_supports_single_label_mid_wildcard_and_svc_prefix() {
        let rules = parse_patterns(consts::DNS_ALWAYS_REAL_IP);

        assert!(matches_any(&rules, "time.apple.com"));
        assert!(matches_any(&rules, "time-macos.apple.com"));
        assert!(matches_any(&rules, "time.windows.com"));
        assert!(matches_any(&rules, "time.asia.apple.com"));
        assert!(!matches_any(&rules, "time.sub1.sub2.com"));
        assert!(matches_any(&rules, "ntp.aliyun.com"));
        assert!(matches_any(&rules, "0.cn.pool.ntp.org"));

        assert!(matches_any(&rules, "captive.apple.com"));
        assert!(matches_any(&rules, "push.apple.com"));
        assert!(matches_any(&rules, "12-courier.push.apple.com"));
        assert!(matches_any(&rules, "localhost.ptlogin2.qq.com"));
        assert!(!matches_any(&rules, "qq.com"));
        assert!(matches_any(&rules, "www.msftconnecttest.com"));
        assert!(matches_any(&rules, "dns.msftncsi.com"));

        assert!(!matches_any(&rules, "nas"));
        assert!(!matches_any(&rules, "router.lan"));
        assert!(!matches_any(&rules, "macbook.local"));
        assert!(!matches_any(&rules, "router.home.arpa"));
        assert!(!matches_any(&rules, "ipv4only.arpa"));

        assert!(matches_any(&rules, "_443._https.time.apple.com"));
        assert!(!matches_any(&rules, "_8443._https.example.com"));

        let custom = parse_patterns(&[
            "*.sub.example",
            "+.multi.example",
            "ntp*.corp.lan",
            "a*a.example",
        ]);
        assert!(!matches_any(&custom, "sub.example"));
        assert!(matches_any(&custom, "a.sub.example"));
        assert!(!matches_any(&custom, "b.a.sub.example"));
        assert!(matches_any(&custom, "multi.example"));
        assert!(matches_any(&custom, "b.a.multi.example"));
        assert!(matches_any(&custom, "ntp01.corp.lan"));
        assert!(!matches_any(&custom, "a.example"));
        assert!(matches_any(&custom, "aa.example"));
        assert!(matches_any(&custom, "aba.example"));

        let star = parse_patterns(&["*"]);
        assert!(matches_any(&star, "nas"));
        assert!(matches_any(&star, "devbox"));
        assert!(!matches_any(&star, "example.com"));
    }

    #[test]
    fn synthesizes_dual_stack_fake_ip_suppresses_svcb_and_preserves_0x20_case() {
        awak::block_on(async {
            let (engine, _pool) = make_test_engine((Ipv4Addr::LOCALHOST, 9).into());

            let q_a = build_query(0x1234, "MiXeDcAsE.ExAmPlE", Rtype::A, Class::IN, true);
            let resp_a = engine.exchange(&q_a).await.unwrap();
            let msg_a = Message::from_octets(&resp_a).unwrap();
            assert_eq!(msg_a.header().id(), 0x1234);
            assert!(msg_a.header().qr());
            assert!(msg_a.header().ra());
            assert!(!msg_a.header().aa());
            assert!(!msg_a.header().ad(), "synthesized reply must clear AD bit");
            assert_eq!(msg_a.header().rcode(), Rcode::NOERROR);
            assert_eq!(
                msg_a.first_question().unwrap().qname().to_string(),
                "MiXeDcAsE.ExAmPlE"
            );
            assert_eq!(
                msg_a.opt().unwrap().udp_payload_size(),
                consts::DNS_EDNS_PAYLOAD_LEN
            );

            let (ip1, ttl) = extract_first_a(&resp_a);
            assert_eq!(ip1, Ipv4Addr::new(198, 18, 0, 4));
            assert_eq!(ttl, consts::DNS_FAKE_IP_TTL_SECS);

            // `AAAA` for the same domain shares offset 4 (`fc00::4`) and preserves 0x20 case.
            let q_aaaa = build_query(0x2345, "mIxEdCaSe.eXaMpLe", Rtype::AAAA, Class::IN, true);
            let resp_aaaa = engine.exchange(&q_aaaa).await.unwrap();
            let msg_aaaa = Message::from_octets(&resp_aaaa).unwrap();
            assert_eq!(
                msg_aaaa.first_question().unwrap().qname().to_string(),
                "mIxEdCaSe.eXaMpLe"
            );
            assert_eq!(
                extract_first_aaaa(&resp_aaaa),
                ("fc00::4".parse().unwrap(), consts::DNS_FAKE_IP_TTL_SECS)
            );

            let q_a2 = build_query(0x5678, "mixedcase.example", Rtype::A, Class::IN, false);
            let resp_a2 = engine.exchange(&q_a2).await.unwrap();
            assert!(Message::from_octets(&resp_a2).unwrap().opt().is_none());
            assert_eq!(extract_first_a(&resp_a2).0, ip1);

            // Both regular domains and `always_real_ip` domains suppress SVCB/HTTPS locally.
            for (name, rtype) in [
                ("mixedcase.example", Rtype::SVCB),
                ("mixedcase.example", Rtype::HTTPS),
                ("_8443._https.mixedcase.example", Rtype::HTTPS),
                ("time.apple.com", Rtype::SVCB),
                ("time.apple.com", Rtype::HTTPS),
            ] {
                let q = build_query(0x2222, name, rtype, Class::IN, true);
                let r = engine.exchange(&q).await.unwrap();
                let m = Message::from_octets(&r).unwrap();
                assert_eq!(m.header().rcode(), Rcode::NOERROR);
                assert_eq!(m.header_counts().ancount(), 0);
            }

            assert!(engine.exchange(&[0u8; 5]).await.is_none());
            assert!(engine.exchange(&resp_a).await.is_none());

            let mut notify = build_query(0x3333, "example.com", Rtype::A, Class::IN, false);
            notify[2] = (notify[2] & !0x78) | (u8::from(Opcode::NOTIFY) << 3);
            let r_notimp = Message::from_octets(engine.exchange(&notify).await.unwrap()).unwrap();
            assert_eq!(r_notimp.header().rcode(), Rcode::NOTIMP);

            let empty_hdr = MessageBuilder::new_vec().finish();
            let r_formerr =
                Message::from_octets(engine.exchange(&empty_hdr).await.unwrap()).unwrap();
            assert_eq!(r_formerr.header().rcode(), Rcode::FORMERR);

            let q_chaos = build_query(0x4444, "version.bind", Rtype::TXT, Class::CH, false);
            let r_refused = Message::from_octets(engine.exchange(&q_chaos).await.unwrap()).unwrap();
            assert_eq!(r_refused.header().rcode(), Rcode::REFUSED);
        });
    }

    #[test]
    fn synthesize_local_names_ddr_and_fake_ip_ptr() {
        awak::block_on(async {
            let (engine, pool) = make_test_engine((Ipv4Addr::LOCALHOST, 9).into());

            let r_loc4 = engine
                .exchange(&build_query(1, "localhost", Rtype::A, Class::IN, false))
                .await
                .unwrap();
            assert_eq!(extract_first_a(&r_loc4).0, Ipv4Addr::LOCALHOST);

            let r_loc6 = engine
                .exchange(&build_query(
                    2,
                    "api.localhost",
                    Rtype::AAAA,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            let loc6 = Message::from_octets(&r_loc6)
                .unwrap()
                .answer()
                .unwrap()
                .limit_to::<Aaaa>()
                .next()
                .unwrap()
                .unwrap()
                .data()
                .addr();
            assert_eq!(loc6, Ipv6Addr::LOCALHOST);

            let r_loc_https = engine
                .exchange(&build_query(3, "localhost", Rtype::HTTPS, Class::IN, false))
                .await
                .unwrap();
            let m_loc_https = Message::from_octets(&r_loc_https).unwrap();
            assert_eq!(m_loc_https.header().rcode(), Rcode::NOERROR);
            assert_eq!(m_loc_https.header_counts().ancount(), 0);

            for blocked in [
                "bad.invalid",
                "_dns.resolver.arpa",
                "4._dns.resolver.arpa",
                "resolver.arpa",
            ] {
                let r = engine
                    .exchange(&build_query(4, blocked, Rtype::SVCB, Class::IN, false))
                    .await
                    .unwrap();
                assert_eq!(
                    Message::from_octets(&r).unwrap().header().rcode(),
                    Rcode::NXDOMAIN,
                    "expected NXDOMAIN for {blocked}"
                );
            }

            // LAN names (`.local`, `.lan`, single-label) take a Fake-IP like any other domain.
            for (idx, name) in ["macbook.local", "router.lan", "nas"]
                .into_iter()
                .enumerate()
            {
                let r = engine
                    .exchange(&build_query(5, name, Rtype::A, Class::IN, false))
                    .await
                    .unwrap();
                assert_eq!(
                    extract_first_a(&r).0,
                    Ipv4Addr::new(198, 18, 0, 4 + idx as u8)
                );
            }

            let fake_ip = pool.allocate_v4("rust-lang.org").unwrap();
            assert_eq!(fake_ip, Ipv4Addr::new(198, 18, 0, 7));

            for arpa in [
                "7.0.18.198.in-addr.arpa",
                "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
            ] {
                let r_ptr = engine
                    .exchange(&build_query(8, arpa, Rtype::PTR, Class::IN, false))
                    .await
                    .unwrap();
                let ptr_name = Message::from_octets(&r_ptr)
                    .unwrap()
                    .answer()
                    .unwrap()
                    .limit_to::<Ptr<_>>()
                    .next()
                    .unwrap()
                    .unwrap()
                    .data()
                    .ptrdname()
                    .to_string();
                assert_eq!(ptr_name, "rust-lang.org");
            }

            for unmapped in [
                "2.0.18.198.in-addr.arpa",
                "99.0.18.198.in-addr.arpa",
                "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
                // `fc00::dead:beef` is inside `fc00::/18` (`contains == true`) beyond v4 offset cap:
                "f.e.e.b.d.a.e.d.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
            ] {
                let r = engine
                    .exchange(&build_query(9, unmapped, Rtype::PTR, Class::IN, false))
                    .await
                    .unwrap();
                assert_eq!(
                    Message::from_octets(&r).unwrap().header().rcode(),
                    Rcode::NXDOMAIN,
                    "expected NXDOMAIN for {unmapped}"
                );
            }
        });
    }

    #[test]
    fn always_real_ip_and_non_address_queries_route_via_upstream_with_tcp_fallback() {
        awak::block_on(async {
            let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tcp_srv = bind_tcp(udp_srv.local_addr().unwrap());
            let (udp_srv, tcp_srv, upstream_addr) = if let Ok(tcp_srv) = tcp_srv {
                let addr = udp_srv.local_addr().unwrap();
                (udp_srv, tcp_srv, addr)
            } else {
                let tcp_srv = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
                let addr = tcp_srv.local_addr().unwrap();
                let udp_srv = UdpSocket::bind(addr).unwrap();
                (udp_srv, tcp_srv, addr)
            };

            let real_ip = Ipv4Addr::new(192, 0, 2, 88);
            let real_ip6: Ipv6Addr = "2001:db8::88".parse().unwrap();
            let tcp_real_ip = Ipv4Addr::new(192, 0, 2, 199);

            let udp_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                for i in 0..8 {
                    let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
                    let reply = match i {
                        5 => build_mock_reply(&buf[..n], false, Some((Aaaa::new(real_ip6), 120))),
                        6 => {
                            let txt = Txt::<Vec<u8>>::build_from_slice(b"v=spf1 -all").unwrap();
                            build_mock_reply(&buf[..n], false, Some((txt, 600)))
                        }
                        7 => build_mock_reply::<A>(&buf[..n], true, None),
                        _ => build_mock_reply(&buf[..n], false, Some((A::new(real_ip), 120))),
                    };
                    udp_srv.send_to(&reply, peer).await.unwrap();
                }
            });

            let tcp_task = awak::spawn(async move {
                let (mut conn, _) = tcp_srv.accept().await.unwrap();
                let mut len_buf = [0u8; 2];
                conn.read_exact(&mut len_buf).await.unwrap();
                let mut qbuf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                conn.read_exact(&mut qbuf).await.unwrap();

                let reply = build_mock_reply(&qbuf, false, Some((A::new(tcp_real_ip), 300)));
                conn.write_all(&(reply.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                conn.write_all(&reply).await.unwrap();
            });

            let (engine, pool) = make_test_engine(upstream_addr);

            // Verify `set_upstreams` strips unusable addresses, both v4/v6 Fake-IPs, and IPv6
            // servers when `ipv6_enabled` is false.
            engine.set_upstreams(
                &[
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
                    IpAddr::V6(Ipv4Addr::new(198, 18, 0, 9).to_ipv6_mapped()),
                    IpAddr::V6("fc00::2".parse().unwrap()),
                    IpAddr::V6("fc00::dead:beef".parse().unwrap()),
                    IpAddr::V6("2400:3200::1".parse().unwrap()),
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                ],
                false,
            );
            assert_eq!(
                &engine.upstream.lock().unwrap().0,
                &[SocketAddr::from(([192, 168, 1, 1], 53)), upstream_addr]
            );
            engine.set_upstreams(&["2400:3200::1".parse().unwrap()], true);
            assert_eq!(
                &engine.upstream.lock().unwrap().0,
                &[
                    SocketAddr::from(("2400:3200::1".parse::<IpAddr>().unwrap(), 53)),
                    upstream_addr
                ]
            );

            // IPv4-mapped IPv6 `fallback` canonicalizes without duplicating in `set_upstreams`.
            let (mapped_engine, _) = make_test_engine(SocketAddr::new(
                IpAddr::V6(Ipv4Addr::new(223, 5, 5, 5).to_ipv6_mapped()),
                53,
            ));
            mapped_engine.set_upstreams(&[IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))], true);
            assert_eq!(
                &mapped_engine.upstream.lock().unwrap().0,
                &[SocketAddr::from(([223, 5, 5, 5], 53))]
            );

            // Primary upstream replying `REFUSED` fails over to `upstream_addr`.
            let refused_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
            let refused_addr = refused_srv.local_addr().unwrap();
            let refused_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, peer) = refused_srv.recv_from(&mut buf).await.unwrap();
                let req = Message::from_octets(&buf[..n]).unwrap();
                let mut b = MessageBuilder::new_vec();
                b.header_mut().set_id(req.header().id());
                b.header_mut().set_qr(true);
                b.header_mut().set_rcode(Rcode::REFUSED);
                let mut qb = b.question();
                qb.push(req.first_question().unwrap()).unwrap();
                refused_srv.send_to(&qb.finish(), peer).await.unwrap();
            });
            {
                let servers = vec![refused_addr, upstream_addr];
                let resolver = Engine::build_resolver(&servers, &engine.connector);
                *engine.upstream.lock().unwrap() = (servers, resolver);
            }
            let resp_failover = engine
                .exchange(&build_query(
                    0x6666,
                    "time.apple.com",
                    Rtype::A,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            assert_eq!(extract_first_a(&resp_failover), (real_ip, 120));
            refused_task.await;

            engine.set_upstreams(&[], true);

            // Both `always_real_ip` names and names rejected by `FakeIpPool` (like IPv4 literals)
            // forward to upstream rather than fabricating `NXDOMAIN`.
            for name in [
                "time.apple.com",
                "ntp.aliyun.com",
                "captive.apple.com",
                "1.1.1.1",
            ] {
                let resp = engine
                    .exchange(&build_query(0x7777, name, Rtype::A, Class::IN, false))
                    .await
                    .unwrap();
                let msg = Message::from_octets(&resp).unwrap();
                assert_eq!(msg.header().id(), 0x7777);
                assert_eq!(extract_first_a(&resp), (real_ip, 120));
                assert!(
                    pool.peek(Ipv4Addr::new(198, 18, 0, 4)).is_none(),
                    "{name} must never allocate a Fake-IP"
                );
            }

            // Repeat `time.apple.com` with different ID and 0x20 case -> served from `Resolver`
            // cache without consuming an extra packet on `udp_srv`, while rewriting ID and QNAME.
            let resp_cached = engine
                .exchange(&build_query(
                    0x7878,
                    "TiMe.ApPlE.cOm",
                    Rtype::A,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            let msg_cached = Message::from_octets(&resp_cached).unwrap();
            assert_eq!(msg_cached.header().id(), 0x7878);
            assert_eq!(
                msg_cached.first_question().unwrap().qname().to_string(),
                "TiMe.ApPlE.cOm"
            );
            assert_eq!(extract_first_a(&resp_cached).0, real_ip);

            // `always_real_ip` `AAAA` also forwards to upstream rather than synthesizing Fake-IPv6.
            let resp_real_aaaa = engine
                .exchange(&build_query(
                    0x7979,
                    "time.apple.com",
                    Rtype::AAAA,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            assert_eq!(extract_first_aaaa(&resp_real_aaaa), (real_ip6, 120));
            assert!(pool.peek(Ipv4Addr::new(198, 18, 0, 4)).is_none());

            // Non-address queries (`TXT`) also resolve via upstream.
            let resp_txt = engine
                .exchange(&build_query(
                    0xabcd,
                    "example.com",
                    Rtype::TXT,
                    Class::IN,
                    true,
                ))
                .await
                .unwrap();
            let msg_txt = Message::from_octets(&resp_txt).unwrap();
            assert_eq!(msg_txt.header().id(), 0xabcd);
            let txt_rec = msg_txt
                .answer()
                .unwrap()
                .limit_to::<Txt<_>>()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(txt_rec.data().as_flat_slice(), Some(&b"v=spf1 -all"[..]));

            // Truncated UDP reply (`TC=1`) automatically retries over TCP.
            let resp_tc = engine
                .exchange(&build_query(
                    0x8888,
                    "push.apple.com",
                    Rtype::A,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            let msg_tc = Message::from_octets(&resp_tc).unwrap();
            assert_eq!(msg_tc.header().id(), 0x8888);
            assert!(!msg_tc.header().tc());
            assert_eq!(extract_first_a(&resp_tc), (tcp_real_ip, 300));

            udp_task.await;
            tcp_task.await;

            // Truncated UDP reply (`TC=1`) is preserved as fallback when TCP `:53` is closed.
            let tc_only_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tc_only_addr = tc_only_udp.local_addr().unwrap();
            let tc_only_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, peer) = tc_only_udp.recv_from(&mut buf).await.unwrap();
                let reply = build_mock_reply(&buf[..n], true, Some((A::new(real_ip), 60)));
                tc_only_udp.send_to(&reply, peer).await.unwrap();
            });
            let (tc_only_engine, _) = make_test_engine(tc_only_addr);
            let resp_tc_fallback = tc_only_engine
                .exchange(&build_query(
                    0x8989,
                    "push.apple.com",
                    Rtype::A,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            let msg_tc_fallback = Message::from_octets(&resp_tc_fallback).unwrap();
            assert_eq!(msg_tc_fallback.header().rcode(), Rcode::NOERROR);
            assert!(msg_tc_fallback.header().tc());
            assert_eq!(extract_first_a(&resp_tc_fallback), (real_ip, 60));
            tc_only_task.await;

            // Unreachable upstream returns `SERVFAIL`.
            let closed_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let dead_addr = closed_udp.local_addr().unwrap();
            drop(closed_udp);
            let (dead_engine, _) = make_test_engine(dead_addr);
            let resp_fail = dead_engine
                .exchange(&build_query(
                    0x9999,
                    "time.apple.com",
                    Rtype::A,
                    Class::IN,
                    false,
                ))
                .await
                .unwrap();
            assert_eq!(
                Message::from_octets(&resp_fail).unwrap().header().rcode(),
                Rcode::SERVFAIL
            );

            // `set_upstreams` with unchanged server list must still flush `DnsCache`.
            let rotating_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let rotating_addr = rotating_udp.local_addr().unwrap();
            let rotating_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let mut a_idx = 0usize;
                let ips = [
                    Ipv4Addr::new(198, 51, 100, 1),
                    Ipv4Addr::new(198, 51, 100, 2),
                ];
                while a_idx < ips.len() {
                    let (n, peer) = rotating_udp.recv_from(&mut buf).await.unwrap();
                    let req = Message::from_octets(&buf[..n]).unwrap();
                    let qtype = req.first_question().unwrap().qtype();
                    let reply = if qtype == Rtype::A {
                        let ip = ips[a_idx];
                        a_idx += 1;
                        build_mock_reply(&buf[..n], false, Some((A::new(ip), 300)))
                    } else {
                        build_mock_reply::<A>(&buf[..n], false, None)
                    };
                    rotating_udp.send_to(&reply, peer).await.unwrap();
                }
            });
            let (rot_engine, _) = make_test_engine(rotating_addr);
            let first_ips = rot_engine.resolve_real("split-dns.test").await.unwrap();
            assert_eq!(first_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);
            let cached_ips = rot_engine.resolve_real("split-dns.test").await.unwrap();
            assert_eq!(cached_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);
            // Same fallback upstream (`next == state.0`) -> cache must still be cleared.
            rot_engine.set_upstreams(&[], true);
            let second_ips = rot_engine.resolve_real("split-dns.test").await.unwrap();
            assert_eq!(second_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]);
            rotating_task.await;
        });
    }
}
