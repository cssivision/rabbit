use std::io;
use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Mmap, Reader, path};

use super::invalid_input;

pub(super) struct GeoDb {
    country: Option<Reader<Mmap>>,
    asn: Option<Reader<Mmap>>,
}

impl GeoDb {
    pub(super) fn open(
        country_path: Option<&Path>,
        asn_path: Option<&Path>,
        need_country: bool,
        need_asn: bool,
    ) -> io::Result<Self> {
        let country = if need_country {
            let p = country_path
                .ok_or_else(|| invalid_input("GEOIP rule requires `geoip_db` in [tun]"))?;
            Some(open_mmdb(p, false)?)
        } else {
            None
        };
        let asn = if need_asn {
            let p =
                asn_path.ok_or_else(|| invalid_input("IP-ASN rule requires `asn_db` in [tun]"))?;
            Some(open_mmdb(p, true)?)
        } else {
            None
        };
        Ok(Self { country, asn })
    }

    pub(super) fn matches_country(&self, ip: IpAddr, expected: [u8; 2]) -> bool {
        self.lookup_iso(ip).is_some_and(|iso| {
            matches!(
                iso.as_bytes(),
                [a, b] if [a.to_ascii_uppercase(), b.to_ascii_uppercase()] == expected
            )
        })
    }

    pub(super) fn matches_asn(&self, ip: IpAddr, expected: u32) -> bool {
        self.lookup_asn(ip) == Some(expected)
    }

    fn lookup_iso(&self, ip: IpAddr) -> Option<&str> {
        let res = self.country.as_ref()?.lookup(ip.to_canonical()).ok()?;
        if !res.has_data() {
            return None;
        }
        res.decode_path::<&str>(&path!["country", "iso_code"])
            .ok()?
            .or_else(|| {
                res.decode_path::<&str>(&path!["registered_country", "iso_code"])
                    .ok()?
            })
    }

    fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let res = self.asn.as_ref()?.lookup(ip.to_canonical()).ok()?;
        if !res.has_data() {
            return None;
        }
        res.decode_path::<u32>(&path!["autonomous_system_number"])
            .ok()?
    }
}

pub(super) fn parse_country(raw: &str) -> io::Result<[u8; 2]> {
    let [a, b] = raw.trim().as_bytes() else {
        return Err(invalid_input(format!(
            "GEOIP requires a 2-letter ISO country code, got {raw:?}"
        )));
    };
    if !a.is_ascii_alphabetic() || !b.is_ascii_alphabetic() {
        return Err(invalid_input(format!(
            "GEOIP requires a 2-letter ISO country code, got {raw:?}"
        )));
    }
    Ok([a.to_ascii_uppercase(), b.to_ascii_uppercase()])
}

pub(super) fn parse_asn(raw: &str) -> io::Result<u32> {
    let s = raw.trim();
    let digits = s
        .strip_prefix("AS")
        .or_else(|| s.strip_prefix("as"))
        .unwrap_or(s);
    digits
        .parse()
        .map_err(|_| invalid_input(format!("invalid IP-ASN number {raw:?}")))
}

fn open_mmdb(path: &Path, expect_asn: bool) -> io::Result<Reader<Mmap>> {
    // SAFETY: MaxMind DB files are read-only assets; callers updating them must write a new
    // file and atomically `rename` it into place rather than truncating an open file in place.
    let reader = unsafe { Reader::open_mmap(path) }
        .map_err(|e| invalid_input(format!("failed to mmap MaxMind DB {path:?}: {e}")))?;
    let db_type = &reader.metadata().database_type;
    let upper = db_type.to_ascii_uppercase();
    let is_asn = upper.contains("ASN") || upper.contains("ISP");
    if expect_asn != is_asn {
        return Err(invalid_input(format!(
            "MaxMind DB {path:?} has incompatible database_type {db_type:?}"
        )));
    }
    Ok(reader)
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    pub(in crate::tun::rule) struct TempDir(pub(in crate::tun::rule) PathBuf);

    impl TempDir {
        pub(in crate::tun::rule) fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rabbit-rule-test-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    enum Val {
        Str(&'static str),
        Uint(u8, u64, usize),
        Array(Vec<Val>),
        Map(Vec<(&'static str, Val)>),
    }

    fn encode_ctrl(ty: u8, size: usize, out: &mut Vec<u8>) {
        if ty < 8 {
            out.push((ty << 5) | (size as u8));
        } else {
            out.push(size as u8);
            out.push(ty - 7);
        }
    }

    fn encode_val(val: &Val, out: &mut Vec<u8>) {
        match val {
            Val::Str(s) => {
                encode_ctrl(2, s.len(), out);
                out.extend_from_slice(s.as_bytes());
            }
            Val::Uint(ty, v, max_bytes) => {
                let full = v.to_be_bytes();
                let slice = &full[8 - max_bytes..];
                let nz = slice.iter().position(|&b| b != 0).unwrap_or(slice.len());
                encode_ctrl(*ty, slice.len() - nz, out);
                out.extend_from_slice(&slice[nz..]);
            }
            Val::Array(items) => {
                encode_ctrl(11, items.len(), out);
                items.iter().for_each(|it| encode_val(it, out));
            }
            Val::Map(entries) => {
                encode_ctrl(7, entries.len(), out);
                for (k, v) in entries {
                    encode_val(&Val::Str(k), out);
                    encode_val(v, out);
                }
            }
        }
    }

    fn build_mmdb(db_type: &'static str, entries: &[(IpAddr, u8, Val)]) -> Vec<u8> {
        let mut nodes = vec![[0usize; 2]];
        let mut leaf_offsets = Vec::new();
        let mut data = Vec::new();

        for (ip, prefix_len, val) in entries {
            leaf_offsets.push(data.len());
            encode_val(val, &mut data);
            let leaf_marker = usize::MAX - (leaf_offsets.len() - 1);

            let (octets, total_bits) = match ip {
                IpAddr::V4(v4) => (
                    Ipv6Addr::from(u128::from(v4.to_bits())).octets(),
                    96 + usize::from(*prefix_len),
                ),
                IpAddr::V6(v6) => (v6.octets(), usize::from(*prefix_len)),
            };

            let mut cur = 0usize;
            for b in 0..total_bits {
                let idx = usize::from((octets[b / 8] >> (7 - (b % 8))) & 1);
                if b + 1 == total_bits {
                    nodes[cur][idx] = leaf_marker;
                } else {
                    if nodes[cur][idx] == 0 || nodes[cur][idx] > usize::MAX / 2 {
                        let next = nodes.len();
                        nodes.push([0, 0]);
                        nodes[cur][idx] = next;
                    }
                    cur = nodes[cur][idx];
                }
            }
        }

        let node_count = nodes.len();
        for node in &mut nodes {
            for slot in node.iter_mut() {
                if *slot == 0 {
                    *slot = node_count;
                } else if *slot > usize::MAX / 2 {
                    *slot = node_count + 16 + leaf_offsets[usize::MAX - *slot];
                }
            }
        }

        let mut out = Vec::with_capacity(node_count * 7 + 32 + data.len() + 128);
        for [left, right] in nodes {
            let (l, r) = (left as u32, right as u32);
            out.extend_from_slice(&[
                (l >> 16) as u8,
                (l >> 8) as u8,
                l as u8,
                (((l >> 24) & 0x0f) << 4 | ((r >> 24) & 0x0f)) as u8,
                (r >> 16) as u8,
                (r >> 8) as u8,
                r as u8,
            ]);
        }
        out.resize(out.len() + 16, 0);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        encode_val(
            &Val::Map(vec![
                ("binary_format_major_version", Val::Uint(5, 2, 2)),
                ("binary_format_minor_version", Val::Uint(5, 0, 2)),
                ("build_epoch", Val::Uint(9, 1_700_000_000, 8)),
                ("database_type", Val::Str(db_type)),
                ("description", Val::Map(vec![("en", Val::Str(db_type))])),
                ("ip_version", Val::Uint(5, 6, 2)),
                ("languages", Val::Array(vec![Val::Str("en")])),
                ("node_count", Val::Uint(6, node_count as u64, 4)),
                ("record_size", Val::Uint(5, 28, 2)),
            ]),
            &mut out,
        );
        out
    }

    pub(in crate::tun::rule) fn write_country_db(
        path: &Path,
        entries: &[(IpAddr, u8, &'static str)],
    ) {
        let recs: Vec<_> = entries
            .iter()
            .map(|&(ip, pfx, iso)| {
                let rec = Val::Map(vec![(
                    "country",
                    Val::Map(vec![("iso_code", Val::Str(iso))]),
                )]);
                (ip, pfx, rec)
            })
            .collect();
        fs::write(path, build_mmdb("GeoLite2-Country", &recs)).unwrap();
    }

    pub(in crate::tun::rule) fn write_asn_db(path: &Path, entries: &[(IpAddr, u8, u32)]) {
        let recs: Vec<_> = entries
            .iter()
            .map(|&(ip, pfx, asn)| {
                let rec = Val::Map(vec![(
                    "autonomous_system_number",
                    Val::Uint(6, u64::from(asn), 4),
                )]);
                (ip, pfx, rec)
            })
            .collect();
        fs::write(path, build_mmdb("GeoLite2-ASN", &recs)).unwrap();
    }

    #[test]
    fn country_and_asn_lookup_and_db_type_validation() {
        let tmp = TempDir::new("geo");
        let country_path = tmp.0.join("Country.mmdb");
        let asn_path = tmp.0.join("ASN.mmdb");
        write_country_db(
            &country_path,
            &[
                (IpAddr::V4(Ipv4Addr::new(223, 5, 5, 0)), 24, "CN"),
                ("2400:3200::".parse().unwrap(), 32, "CN"),
            ],
        );
        write_asn_db(
            &asn_path,
            &[(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 0)), 24, 13335)],
        );

        assert_eq!(parse_country("cn").unwrap(), *b"CN");
        assert!(parse_country("USA").is_err());
        assert_eq!(parse_asn("AS13335").unwrap(), 13335);

        assert!(GeoDb::open(None, None, true, false).is_err());
        assert!(GeoDb::open(Some(&asn_path), None, true, false).is_err());
        assert!(GeoDb::open(None, Some(&country_path), false, true).is_err());

        let empty_path = tmp.0.join("empty.mmdb");
        fs::write(&empty_path, b"").unwrap();
        assert_eq!(
            GeoDb::open(Some(&empty_path), None, true, false)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let geo = GeoDb::open(Some(&country_path), Some(&asn_path), true, true).unwrap();
        assert!(geo.matches_country("223.5.5.5".parse().unwrap(), *b"CN"));
        assert!(geo.matches_country("2400:3200::1".parse().unwrap(), *b"CN"));
        assert!(!geo.matches_country("8.8.8.8".parse().unwrap(), *b"CN"));
        assert!(geo.matches_asn("1.1.1.1".parse().unwrap(), 13335));
        assert!(!geo.matches_asn("8.8.8.8".parse().unwrap(), 13335));

        // Atomic `rename` update while `geo` holds an active `Mmap` keeps existing reader valid.
        let staged = tmp.0.join("Country.mmdb.new");
        write_country_db(
            &staged,
            &[(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)), 24, "US")],
        );
        fs::rename(&staged, &country_path).unwrap();
        assert!(geo.matches_country("223.5.5.5".parse().unwrap(), *b"CN"));
        let geo_reloaded = GeoDb::open(Some(&country_path), None, true, false).unwrap();
        assert!(geo_reloaded.matches_country("8.8.8.8".parse().unwrap(), *b"US"));
    }
}
