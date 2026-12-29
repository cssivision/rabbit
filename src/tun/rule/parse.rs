use std::fs;
use std::io;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use smoltcp::wire::{IpCidr, Ipv4Cidr, Ipv6Cidr};

use super::domain::{self, DomainSet};
use super::geo::{parse_asn, parse_country};
use super::{Action, Matcher, invalid_input};

const MAX_COMPOUND_DEPTH: usize = 16;

/// Parsed top-level rule statement produced from a single configuration line.
pub(super) enum Stmt {
    Rule {
        matcher: Matcher,
        action: Action,
        pre_matching: bool,
    },
    Final {
        action: Action,
        dns_failed: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Top,
    Sub,
    Final,
}

#[derive(Default)]
struct Modifiers {
    no_resolve: bool,
    pre_matching: bool,
    dns_failed: bool,
}

impl Modifiers {
    fn parse(raw_mods: &[&str], scope: Scope) -> io::Result<Self> {
        let mut out = Self::default();
        for &m in raw_mods {
            match (scope, m.trim().to_ascii_uppercase().as_str()) {
                (_, "EXTENDED-MATCHING") => {}
                (Scope::Top | Scope::Sub, "NO-RESOLVE") => out.no_resolve = true,
                (Scope::Top, "PRE-MATCHING") => out.pre_matching = true,
                (Scope::Final, "DNS-FAILED") => out.dns_failed = true,
                _ => return Err(invalid_input(format!("unsupported rule modifier {m:?}"))),
            }
        }
        Ok(out)
    }
}

/// Parses a single configuration line into a [`Stmt`], returning `Ok(None)` for blank or comment lines.
pub(super) fn parse_line(raw_line: &str, base_dir: &Path) -> io::Result<Option<Stmt>> {
    let Some(line) = clean_line(raw_line) else {
        return Ok(None);
    };
    let cols = split_top_commas(line)?;
    let kind = cols[0].trim().to_ascii_uppercase();

    if kind == "FINAL" {
        let (&raw_act, raw_mods) = cols[1..]
            .split_first()
            .ok_or_else(|| invalid_input("FINAL missing action"))?;
        let action = raw_act.parse()?;
        let dns_failed = Modifiers::parse(raw_mods, Scope::Final)?.dns_failed;
        return Ok(Some(Stmt::Final { action, dns_failed }));
    }
    if is_unsupported_l7(&kind) {
        return Err(invalid_input("L7/host rule is not supported by L3/L4 TUN"));
    }
    if cols.len() < 3 {
        return Err(invalid_input("missing rule value or action"));
    }

    let action: Action = cols[2].parse()?;
    let mods = Modifiers::parse(&cols[3..], Scope::Top)?;
    let matcher = match kind.as_str() {
        "DOMAIN-SET" => load_domain_set(cols[1], base_dir)?,
        "RULE-SET" => load_rule_set(cols[1], base_dir, mods.no_resolve)?,
        _ => parse_expr(&kind, cols[1], mods.no_resolve, 0)?,
    };

    Ok(Some(Stmt::Rule {
        matcher,
        action,
        pre_matching: mods.pre_matching,
    }))
}

fn parse_expr(kind: &str, val: &str, no_resolve: bool, depth: usize) -> io::Result<Matcher> {
    match kind {
        "DOMAIN" => Ok(Matcher::DomainExact(domain::parse_exact(val)?)),
        "DOMAIN-SUFFIX" => Ok(Matcher::DomainSuffix(domain::parse_suffix(val)?)),
        "DOMAIN-KEYWORD" => Ok(Matcher::DomainKeyword(domain::parse_keyword(val)?)),
        "DOMAIN-WILDCARD" => Ok(Matcher::DomainWildcard(domain::parse_wildcard(val)?)),
        "IP-CIDR" => Ok(Matcher::IpCidr {
            cidr: parse_cidr(val, false)?,
            no_resolve,
        }),
        "IP-CIDR6" => Ok(Matcher::IpCidr {
            cidr: parse_cidr(val, true)?,
            no_resolve,
        }),
        "GEOIP" => Ok(Matcher::GeoIp {
            country: parse_country(val)?,
            no_resolve,
        }),
        "IP-ASN" => Ok(Matcher::IpAsn {
            asn: parse_asn(val)?,
            no_resolve,
        }),
        "DST-PORT" | "DEST-PORT" => Ok(Matcher::DstPort(parse_port_range(val)?)),
        "PROTOCOL" => Ok(Matcher::Protocol(val.parse()?)),
        "AND" | "OR" | "NOT" => parse_compound(kind, val, no_resolve, depth),
        _ if is_unsupported_l7(kind) => {
            Err(invalid_input("L7/host rule is not supported by L3/L4 TUN"))
        }
        _ => Err(invalid_input(format!("unsupported rule type {kind:?}"))),
    }
}

fn parse_compound(kind: &str, val: &str, no_resolve: bool, depth: usize) -> io::Result<Matcher> {
    if depth >= MAX_COMPOUND_DEPTH {
        return Err(invalid_input("compound rule nesting exceeds limit"));
    }
    let subs: Vec<Matcher> = unwrap_paren_list(val)?
        .into_iter()
        .map(|expr| parse_sub_expr(expr, no_resolve, depth + 1))
        .collect::<io::Result<_>>()?;

    match kind {
        "NOT" => {
            let [sub]: [Matcher; 1] = subs
                .try_into()
                .map_err(|_| invalid_input("NOT rule must contain exactly one sub-condition"))?;
            Ok(Matcher::Not(Box::new(sub)))
        }
        "AND" => Ok(Matcher::And(subs.into_boxed_slice())),
        _ => Ok(Matcher::Or(subs.into_boxed_slice())),
    }
}

fn parse_sub_expr(expr: &str, inherited_no_resolve: bool, depth: usize) -> io::Result<Matcher> {
    let cols = split_top_commas(expr)?;
    if cols.len() == 1 {
        return Ok(Matcher::IpCidr {
            cidr: parse_cidr(cols[0], false)?,
            no_resolve: inherited_no_resolve,
        });
    }

    let kind = cols[0].trim().to_ascii_uppercase();
    if matches!(kind.as_str(), "RULE-SET" | "DOMAIN-SET" | "FINAL") {
        return Err(invalid_input("set or FINAL rule cannot be nested"));
    }

    let mods = Modifiers::parse(&cols[2..], Scope::Sub)?;
    parse_expr(
        &kind,
        cols[1],
        inherited_no_resolve || mods.no_resolve,
        depth,
    )
}

fn load_domain_set(raw_path: &str, base_dir: &Path) -> io::Result<Matcher> {
    let path = resolve_set_path(raw_path, base_dir)?;
    let content = fs::read_to_string(&path).map_err(|e| {
        io::Error::new(e.kind(), format!("failed to read DOMAIN-SET {path:?}: {e}"))
    })?;

    let mut set = DomainSet::default();
    for (idx, raw_line) in content.lines().enumerate() {
        let Some(line) = clean_line(raw_line) else {
            continue;
        };
        set.insert_entry(line).map_err(|e| {
            invalid_input(format!(
                "invalid DOMAIN-SET line {}:{}: {e}",
                path.display(),
                idx + 1
            ))
        })?;
    }
    Ok(Matcher::DomainSet(set))
}

fn load_rule_set(raw_path: &str, base_dir: &Path, no_resolve: bool) -> io::Result<Matcher> {
    let path = resolve_set_path(raw_path, base_dir)?;
    let content = fs::read_to_string(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to read RULE-SET {path:?}: {e}")))?;

    let mut domains = DomainSet::default();
    let mut rules = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let Some(line) = clean_line(raw_line) else {
            continue;
        };
        if let Some((head, _)) = line.split_once(',')
            && is_unsupported_l7(&head.trim().to_ascii_uppercase())
        {
            log::warn!(
                "skipping unsupported L7/host rule in {}:{}: {}",
                path.display(),
                idx + 1,
                line
            );
            continue;
        }

        let matcher = parse_sub_expr(line, no_resolve, 0).map_err(|e| {
            invalid_input(format!(
                "invalid RULE-SET entry {}:{}: {e}",
                path.display(),
                idx + 1
            ))
        })?;
        match matcher {
            Matcher::DomainExact(d) => domains.insert_exact(d),
            Matcher::DomainSuffix(s) => domains.insert_suffix(s),
            other => rules.push(other),
        }
    }

    Ok(Matcher::RuleSet {
        domains,
        rules: rules.into_boxed_slice(),
    })
}

fn resolve_set_path(raw: &str, base_dir: &Path) -> io::Result<PathBuf> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(invalid_input("empty set file path"));
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Err(invalid_input(
            "remote HTTP(S) rule sets are not supported; provide a local file path",
        ));
    }
    let path = Path::new(s);
    if path.is_absolute() || base_dir.as_os_str().is_empty() {
        Ok(path.to_path_buf())
    } else {
        Ok(base_dir.join(path))
    }
}

fn parse_port_range(raw: &str) -> io::Result<RangeInclusive<u16>> {
    let (lo, hi) = if let Some((a, b)) = raw.split_once('-') {
        let lo: u16 = a
            .trim()
            .parse()
            .map_err(|_| invalid_input("invalid start port"))?;
        let hi: u16 = b
            .trim()
            .parse()
            .map_err(|_| invalid_input("invalid end port"))?;
        (lo, hi)
    } else {
        let p: u16 = raw
            .trim()
            .parse()
            .map_err(|_| invalid_input("invalid port"))?;
        (p, p)
    };
    if lo == 0 || lo > hi {
        return Err(invalid_input("port range must satisfy 1 <= start <= end"));
    }
    Ok(lo..=hi)
}

fn parse_cidr(raw: &str, v6_only: bool) -> io::Result<IpCidr> {
    let s = raw.trim();
    if v6_only && !s.contains(':') {
        return Err(invalid_input(format!(
            "IP-CIDR6 requires an IPv6 CIDR, got {raw:?}"
        )));
    }
    if let Ok(cidr) = s.parse::<IpCidr>() {
        return Ok(match cidr {
            IpCidr::Ipv4(c4) => IpCidr::Ipv4(c4),
            IpCidr::Ipv6(c6) => match c6.address().to_ipv4_mapped() {
                Some(v4) if c6.prefix_len() >= 96 => {
                    IpCidr::Ipv4(Ipv4Cidr::new(v4, c6.prefix_len() - 96))
                }
                _ => IpCidr::Ipv6(c6),
            },
        });
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(match ip.to_canonical() {
            IpAddr::V4(v4) => IpCidr::Ipv4(Ipv4Cidr::new(v4, 32)),
            IpAddr::V6(v6) => IpCidr::Ipv6(Ipv6Cidr::new(v6, 128)),
        });
    }
    Err(invalid_input(format!("invalid IP CIDR {s:?}")))
}

fn is_unsupported_l7(kind: &str) -> bool {
    matches!(kind, "USER-AGENT" | "URL-REGEX" | "SCRIPT" | "PROCESS-NAME")
}

fn unwrap_paren_list(s: &str) -> io::Result<Vec<&str>> {
    let inner = strip_enclosing_parens(s)?;
    if inner.is_empty() {
        return Err(invalid_input("empty compound rule"));
    }
    split_top_commas(inner)?
        .into_iter()
        .map(strip_enclosing_parens)
        .collect()
}

fn split_top_commas(s: &str) -> io::Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| invalid_input("unbalanced ')'"))?;
            }
            ',' if depth == 0 => {
                parts.push(s[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(invalid_input("unbalanced '('"));
    }
    parts.push(s[start..].trim());
    Ok(parts)
}

fn strip_enclosing_parens(s: &str) -> io::Result<&str> {
    let s = s.trim();
    if !s.starts_with('(') || !s.ends_with(')') {
        return Err(invalid_input("expected '(...)' group"));
    }
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && idx + 1 != s.len() {
                    return Err(invalid_input("unexpected tokens after ')'"));
                }
            }
            _ => {}
        }
    }
    Ok(s[1..s.len() - 1].trim())
}

fn clean_line(raw: &str) -> Option<&str> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with(['#', ';']) || s.starts_with("//") {
        return None;
    }
    let bytes = s.as_bytes();
    let s = (0..bytes.len())
        .find(|&i| {
            matches!(bytes[i], b' ' | b'\t')
                && (bytes.get(i + 1) == Some(&b'#') || bytes.get(i + 1..i + 3) == Some(b"//"))
        })
        .map_or(s, |i| s[..i].trim_end());
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_syntax_l7_and_remote_sets() {
        assert_eq!(
            clean_line("  DOMAIN,a.com,PROXY // inline # hash  "),
            Some("DOMAIN,a.com,PROXY")
        );
        assert_eq!(clean_line("  # full comment"), None);

        let dot = Path::new(".");
        for bad in [
            "USER-AGENT, curl*, PROXY",
            "RULE-SET,https://example.com/a.list,PROXY",
            "DOMAIN-SET,,DIRECT",
            "IP-CIDR6,10.0.0.0/8,DIRECT",
            "DST-PORT,8080-80,DIRECT",
            "AND,((PROTOCOL,TCP),PROXY",
            "NOT,((PROTOCOL,TCP),(DST-PORT,80)),PROXY",
            "DOMAIN,a.com,PROXY,dns-failed",
            "FINAL,PROXY,no-resolve",
        ] {
            assert!(parse_line(bad, dot).is_err(), "expected error for `{bad}`");
        }
    }
}
