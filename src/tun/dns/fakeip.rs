use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

const MAX_FAKE_IP_ENTRIES: usize = 65_536;

/// Non-unicast or link-pinned IPv4 subnets unsuitable for TUN Fake-IP allocation.
const RESERVED_V4_CIDRS: &[Ipv4Cidr] = &[
    Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8), // 0.0.0.0/8 (RFC 1122 "this network")
    Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8), // 127.0.0.0/8 (loopback)
    Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16), // 169.254.0.0/16 (RFC 3927 link-local)
    Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 3), // 224.0.0.0/3 (multicast + reserved + broadcast)
];

/// Non-unicast, link-pinned, or IPv4-mapped IPv6 subnets unsuitable for TUN Fake-IP allocation.
const RESERVED_V6_CIDRS: &[Ipv6Cidr] = &[
    Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 128), // ::/128
    Ipv6Cidr::new(Ipv6Addr::LOCALHOST, 128),   // ::1/128
    Ipv6Cidr::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96), // ::ffff:0:0/96 (IPv4-mapped)
    Ipv6Cidr::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // fe80::/10 (link-local)
    Ipv6Cidr::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8), // ff00::/8 (multicast)
];

/// Bounded dual-stack Fake-IP pool with amortized O(1) CLOCK (second-chance) eviction.
///
/// Pairs each IPv4 Fake-IP with a deterministic IPv6 Fake-IP at the identical subnet offset
/// (`offset = v4 - v4_net`, `v6 = v6_net | offset`), sharing a single `Vec<Entry>`, CLOCK
/// `used` bit, and `<ipv4>\t<domain>` snapshot across both address families.
pub(in crate::tun) struct FakeIpPool {
    v4_cidr: Ipv4Cidr,
    v6_cidr: Ipv6Cidr,
    reserved: Box<[Ipv4Addr]>,
    max_entries: usize,
    snapshot: SnapshotFile,
    inner: Mutex<PoolInner>,
}

struct Entry {
    ip: Ipv4Addr,
    domain: Arc<str>,
    used: bool,
}

struct PoolInner {
    next_ip: u32,
    cursor: usize,
    entries: Vec<Entry>,
    by_domain: HashMap<Arc<str>, usize>,
    by_ip: HashMap<Ipv4Addr, usize>,
    dirty: bool,
}

impl FakeIpPool {
    pub(in crate::tun) fn new(
        v4_cidr: Ipv4Cidr,
        v6_cidr: Ipv6Cidr,
        extra_reserved: &[IpAddr],
        snapshot_path: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        if RESERVED_V4_CIDRS
            .iter()
            .any(|res| v4_cidr.contains_subnet(res) || res.contains_subnet(&v4_cidr))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Fake-IPv4 CIDR {v4_cidr} overlaps reserved address space"),
            ));
        }
        if RESERVED_V6_CIDRS
            .iter()
            .any(|res| v6_cidr.contains_subnet(res) || res.contains_subnet(&v6_cidr))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Fake-IPv6 CIDR {v6_cidr} overlaps reserved address space"),
            ));
        }
        if 128 - v6_cidr.prefix_len() < 32 - v4_cidr.prefix_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Fake-IPv6 CIDR {v6_cidr} has fewer host bits than {v4_cidr}"),
            ));
        }

        let v4_cidr = v4_cidr.network();
        let v6_cidr = normalize_v6_cidr(v6_cidr);
        let first = v4_cidr.address();
        let Some(last) = v4_cidr.broadcast() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Fake-IPv4 CIDR {v4_cidr} has no usable host addresses after reservations"),
            ));
        };

        let v4_net = first.to_bits();
        let v4_last = last.to_bits();

        let mut reserved = Vec::with_capacity(5 + extra_reserved.len());
        // Reserve offsets `0..4` (`.0` network, `.1` default TUN local, `.2` default virtual DNS,
        // `.3` default /30 broadcast) and the IPv4 subnet broadcast offset.
        for offset in 0..4u32 {
            let candidate = v4_net.saturating_add(offset);
            if candidate <= v4_last {
                reserved.push(Ipv4Addr::from_bits(candidate));
            }
        }
        reserved.push(last);
        for &raw in extra_reserved {
            let mapped = match raw.to_canonical() {
                IpAddr::V4(v4) => v4_cidr.contains_addr(&v4).then_some(v4),
                IpAddr::V6(v6) => map_v6_to_v4(v4_cidr, v6_cidr, v6),
            };
            if let Some(v4) = mapped {
                reserved.push(v4);
            }
        }
        reserved.sort_unstable();
        reserved.dedup();

        let total = u64::from(v4_last) - u64::from(v4_net) + 1;
        let usable = total.saturating_sub(reserved.len() as u64);
        if usable == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Fake-IPv4 CIDR {v4_cidr} has no usable host addresses after reservations"),
            ));
        }

        let max_entries = usable.min(MAX_FAKE_IP_ENTRIES as u64) as usize;
        let mut pool = Self {
            v4_cidr,
            v6_cidr,
            reserved: reserved.into_boxed_slice(),
            max_entries,
            snapshot: SnapshotFile::new(snapshot_path),
            inner: Mutex::new(PoolInner::new(v4_net)),
        };
        pool.load_snapshot()?;
        Ok(pool)
    }

    pub(in crate::tun) fn v4_cidr(&self) -> Ipv4Cidr {
        self.v4_cidr
    }

    pub(in crate::tun) fn tun_v4(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.v4_cidr.address().to_bits() + 1)
    }

    pub(in crate::tun) fn dns_v4(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.v4_cidr.address().to_bits() + 2)
    }

    pub(in crate::tun) fn tun_v6_cidr(&self) -> Ipv6Cidr {
        let addr = Ipv6Addr::from_bits(self.v6_cidr.address().to_bits() | 1);
        Ipv6Cidr::new(addr, self.v6_cidr.prefix_len())
    }

    pub(in crate::tun) fn contains(&self, ip: impl Into<IpAddr>) -> bool {
        match ip.into().to_canonical() {
            IpAddr::V4(v4) => self.v4_cidr.contains_addr(&v4),
            IpAddr::V6(v6) => self.v6_cidr.contains_addr(&v6),
        }
    }

    /// Allocates or returns the IPv4 Fake-IP for `domain`, marking existing entries as used.
    pub(in crate::tun) fn allocate_v4(&self, domain: &str) -> Option<Ipv4Addr> {
        let norm = normalize_domain(domain)?;
        let mut guard = self.inner.lock().unwrap();
        let inner = &mut *guard;

        if let Some(&idx) = inner.by_domain.get(norm.as_str()) {
            let entry = &mut inner.entries[idx];
            entry.used = true;
            return Some(entry.ip);
        }

        let domain: Arc<str> = Arc::from(norm);

        if inner.entries.len() < self.max_entries
            && let Some(fresh_ip) = self.next_unallocated_ip(inner)
        {
            inner.insert(fresh_ip, domain);
            inner.dirty = true;
            return Some(fresh_ip);
        }

        // Pool is at capacity: scan via CLOCK (second-chance) and reuse the first cold entry's IP.
        let len = inner.entries.len();
        debug_assert!(len > 0);
        let victim_idx = loop {
            let idx = inner.cursor;
            inner.cursor = (idx + 1) % len;
            if inner.entries[idx].used {
                inner.entries[idx].used = false;
            } else {
                break idx;
            }
        };

        let old_domain =
            std::mem::replace(&mut inner.entries[victim_idx].domain, Arc::clone(&domain));
        inner.by_domain.remove(&old_domain);
        inner.by_domain.insert(domain, victim_idx);
        inner.dirty = true;
        Some(inner.entries[victim_idx].ip)
    }

    /// Allocates or returns the paired IPv6 Fake-IP for `domain` at the identical slot offset.
    pub(in crate::tun) fn allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        let v4 = self.allocate_v4(domain)?;
        let offset = v4.to_bits() - self.v4_cidr.address().to_bits();
        Some(Ipv6Addr::from_bits(
            self.v6_cidr.address().to_bits() | u128::from(offset),
        ))
    }

    /// Looks up the domain mapped to `ip` (`V4` or `V6`) and marks it as used for CLOCK retention.
    pub(in crate::tun) fn lookup(&self, ip: impl Into<IpAddr>) -> Option<Arc<str>> {
        let v4 = self.to_slot_v4(ip.into())?;
        let mut guard = self.inner.lock().unwrap();
        let idx = *guard.by_ip.get(&v4)?;
        let entry = &mut guard.entries[idx];
        entry.used = true;
        Some(Arc::clone(&entry.domain))
    }

    /// Read-only reverse lookup (`V4` or `V6`) that does not alter CLOCK `used` bits or `dirty`.
    pub(in crate::tun) fn peek(&self, ip: impl Into<IpAddr>) -> Option<Arc<str>> {
        let v4 = self.to_slot_v4(ip.into())?;
        let guard = self.inner.lock().unwrap();
        let idx = *guard.by_ip.get(&v4)?;
        Some(Arc::clone(&guard.entries[idx].domain))
    }

    /// Atomically persists cold-first mappings to the snapshot file.
    /// Skips disk I/O when `!dirty` and either the pool is empty or the file already exists.
    pub(in crate::tun) fn save_snapshot(&self) -> io::Result<()> {
        let records = {
            let mut guard = self.inner.lock().unwrap();
            if !guard.dirty && (guard.entries.is_empty() || self.snapshot.exists()) {
                return Ok(());
            }
            let records = guard.ordered_records();
            guard.dirty = false;
            records
        };

        if let Err(e) = self.snapshot.save(&records) {
            self.inner.lock().unwrap().dirty = true;
            return Err(e);
        }
        Ok(())
    }

    fn to_slot_v4(&self, ip: IpAddr) -> Option<Ipv4Addr> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.v4_cidr.contains_addr(&v4).then_some(v4),
            IpAddr::V6(v6) => map_v6_to_v4(self.v4_cidr, self.v6_cidr, v6),
        }
    }

    fn load_snapshot(&mut self) -> io::Result<()> {
        let Self {
            v4_cidr,
            reserved,
            max_entries,
            snapshot,
            inner,
            ..
        } = self;
        let inner = inner.get_mut().unwrap();

        snapshot.load(|record| {
            let Some((ip, raw_domain)) = record else {
                inner.dirty = true;
                return;
            };
            if !v4_cidr.contains_addr(&ip) || reserved.binary_search(&ip).is_ok() {
                inner.dirty = true;
                return;
            }
            let Some(norm) = normalize_domain(raw_domain) else {
                inner.dirty = true;
                return;
            };
            if inner.entries.len() >= *max_entries
                || inner.by_ip.contains_key(&ip)
                || inner.by_domain.contains_key(norm.as_str())
            {
                inner.dirty = true;
                return;
            }
            inner.insert(ip, Arc::from(norm));
        })
    }

    fn next_unallocated_ip(&self, inner: &mut PoolInner) -> Option<Ipv4Addr> {
        let v4_last = self.v4_cidr.broadcast()?.to_bits();
        while inner.next_ip <= v4_last {
            let candidate = Ipv4Addr::from_bits(inner.next_ip);
            // Safe: `FakeIpPool::new` rejects `>= 224.0.0.0`, so `v4_last < u32::MAX`.
            inner.next_ip += 1;
            if self.reserved.binary_search(&candidate).is_ok() {
                continue;
            }
            if inner.by_ip.contains_key(&candidate) {
                continue;
            }
            return Some(candidate);
        }
        None
    }
}

const fn normalize_v6_cidr(cidr: Ipv6Cidr) -> Ipv6Cidr {
    let prefix = cidr.prefix_len();
    let net_bits = if prefix == 0 {
        0
    } else {
        cidr.address().to_bits() & (u128::MAX << (128 - prefix))
    };
    Ipv6Cidr::new(Ipv6Addr::from_bits(net_bits), prefix)
}

fn map_v6_to_v4(v4_cidr: Ipv4Cidr, v6_cidr: Ipv6Cidr, v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if !v6_cidr.contains_addr(&v6) {
        return None;
    }
    let v4_net = v4_cidr.address().to_bits();
    let v4_last = v4_cidr.broadcast()?.to_bits();
    let offset = u32::try_from(v6.to_bits() - v6_cidr.address().to_bits()).ok()?;
    let mapped = v4_net.checked_add(offset).filter(|&b| b <= v4_last)?;
    Some(Ipv4Addr::from_bits(mapped))
}

impl PoolInner {
    fn new(first_ip: u32) -> Self {
        Self {
            next_ip: first_ip,
            cursor: 0,
            entries: Vec::new(),
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
            dirty: false,
        }
    }

    fn insert(&mut self, ip: Ipv4Addr, domain: Arc<str>) {
        let idx = self.entries.len();
        self.entries.push(Entry {
            ip,
            domain: Arc::clone(&domain),
            used: false,
        });
        self.by_domain.insert(domain, idx);
        self.by_ip.insert(ip, idx);
    }

    fn ordered_records(&self) -> Vec<(Ipv4Addr, Arc<str>)> {
        let (before, from_cursor) = self.entries.split_at(self.cursor);
        let ring = || from_cursor.iter().chain(before);
        ring()
            .filter(|e| !e.used)
            .chain(ring().filter(|e| e.used))
            .map(|e| (e.ip, Arc::clone(&e.domain)))
            .collect()
    }
}

struct SnapshotFile {
    path: PathBuf,
}

impl SnapshotFile {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Streams `<ipv4>\t<domain>` lines via `BufReader` reusing a single line buffer.
    /// Missing snapshot files (`NotFound`) return `Ok(())` without invoking `visit`.
    fn load(&self, mut visit: impl FnMut(Option<(Ipv4Addr, &str)>)) -> io::Result<()> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };

        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            if reader.read_until(b'\n', &mut buf)? == 0 {
                return Ok(());
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                visit(None);
                continue;
            };
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let record = line
                .split_once('\t')
                .and_then(|(ip, dom)| Some((ip.trim().parse().ok()?, dom.trim())));
            visit(record);
        }
    }

    /// Streams `<ipv4>\t<domain>\n` records via `BufWriter` to a sibling temp file,
    /// `sync_all`s it, and atomically renames it onto `self.path`.
    fn save(&self, records: &[(Ipv4Addr, Arc<str>)]) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let tmp_path = self.temp_path();
        let res = Self::write_records(&tmp_path, records)
            .and_then(|()| fs::rename(&tmp_path, &self.path));
        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    fn temp_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fakeip.db");
        let mut nonce = [0u8; 4];
        rand::fill(&mut nonce);
        let tmp_name = format!(
            ".{file_name}.tmp.{}.{:08x}",
            std::process::id(),
            u32::from_ne_bytes(nonce)
        );
        self.path.with_file_name(tmp_name)
    }

    fn write_records(tmp_path: &Path, records: &[(Ipv4Addr, Arc<str>)]) -> io::Result<()> {
        let mut writer = BufWriter::new(File::create(tmp_path)?);
        for (ip, domain) in records {
            writeln!(writer, "{ip}\t{domain}")?;
        }
        let file = writer.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()
    }
}

fn normalize_domain(domain: &str) -> Option<String> {
    let s = domain.strip_suffix('.').unwrap_or(domain);
    if s.is_empty() || s.len() > 253 || s.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    for label in s.split('.') {
        if !(1..=63).contains(&label.len())
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_snapshot_path() -> PathBuf {
        let mut rnd = [0u8; 4];
        rand::fill(&mut rnd);
        std::env::temp_dir().join(format!(
            "rabbit_fakeip_test_{}_{:08x}.snapshot",
            std::process::id(),
            u32::from_ne_bytes(rnd)
        ))
    }

    fn default_v6() -> Ipv6Cidr {
        "fc00::/18".parse().unwrap()
    }

    #[test]
    fn cidr_validation_and_reserved_filtering() {
        assert!("198.18.0.0/33".parse::<Ipv4Cidr>().is_err());
        assert!("198.18.0.0".parse::<Ipv4Cidr>().is_err());
        assert!("fc00::/129".parse::<Ipv6Cidr>().is_err());
        assert!("fc00::".parse::<Ipv6Cidr>().is_err());

        for bad_v4 in [
            "0.0.0.0/0",
            "0.0.0.0/8",
            "127.0.0.0/8",
            "126.0.0.0/7",
            "169.254.0.0/16",
            "169.254.10.0/24",
            "169.0.0.0/8",
            "224.0.0.0/4",
            "192.0.0.0/2",
            "198.18.0.1/30",
            "198.18.0.0/31",
            "198.18.0.0/32",
        ] {
            let v4: Ipv4Cidr = bad_v4.parse().unwrap();
            assert!(
                FakeIpPool::new(v4, default_v6(), &[], temp_snapshot_path()).is_err(),
                "expected FakeIpPool::new({bad_v4}) to fail"
            );
        }

        for bad_v6 in [
            "::/0",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "::ffff:198.18.0.0/112",
            "fe80::/10",
            "fe80::/64",
            "ff00::/8",
            "ff02::/16",
            // Narrower host bit width (`8` bits) than `198.18.0.0/15` (`17` bits):
            "fc00::/120",
        ] {
            let v4: Ipv4Cidr = "198.18.0.0/15".parse().unwrap();
            let v6: Ipv6Cidr = bad_v6.parse().unwrap();
            assert!(
                FakeIpPool::new(v4, v6, &[], temp_snapshot_path()).is_err(),
                "expected FakeIpPool::new(v6={bad_v6}) to fail"
            );
        }

        // `/29` (`198.18.0.0..=198.18.0.7`) paired with non-zero host bit `198.18.0.3/29` + `fc00::1/64`
        // normalizes to network addresses and, with extra reserved `fc00::5`, leaves `{4, 6}` usable.
        let v4_cidr: Ipv4Cidr = "198.18.0.3/29".parse().unwrap();
        let v6_cidr: Ipv6Cidr = "fc00::1/64".parse().unwrap();
        let extra = [IpAddr::V6("fc00::5".parse().unwrap())];
        let pool = FakeIpPool::new(v4_cidr, v6_cidr, &extra, temp_snapshot_path()).unwrap();
        assert_eq!(pool.v4_cidr(), "198.18.0.0/29".parse().unwrap());
        assert_eq!(pool.v6_cidr, "fc00::/64".parse().unwrap());

        let is_usable = |ip: IpAddr| {
            pool.to_slot_v4(ip)
                .is_some_and(|v4| pool.reserved.binary_search(&v4).is_err())
        };

        for reserved_offset in [0u8, 1, 2, 3, 5, 7] {
            let v4 = Ipv4Addr::new(198, 18, 0, reserved_offset);
            let v6 = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, u16::from(reserved_offset));
            assert!(pool.contains(v4));
            assert!(pool.contains(v6));
            assert!(!is_usable(v4.into()));
            assert!(!is_usable(v6.into()));
        }
        // `fc00::dead` is inside `fc00::/64` (`contains == true`), but beyond `/29` max offset `7`.
        let orphan_v6: Ipv6Addr = "fc00::dead".parse().unwrap();
        assert!(pool.contains(orphan_v6));
        assert!(!is_usable(orphan_v6.into()));

        for usable_offset in [4u8, 6] {
            let v4 = Ipv4Addr::new(198, 18, 0, usable_offset);
            let v6 = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, u16::from(usable_offset));
            assert!(is_usable(v4.into()));
            assert!(is_usable(v6.into()));
        }
        assert!(!pool.contains(Ipv4Addr::new(198, 18, 0, 8)));
        assert!(!pool.contains("fd00::4".parse::<Ipv6Addr>().unwrap()));

        // Dual-stack `allocate_v4` + `allocate_v6` for the same domain shares a single slot.
        assert_eq!(
            pool.allocate_v4("a.example"),
            Some(Ipv4Addr::new(198, 18, 0, 4))
        );
        assert_eq!(
            pool.allocate_v6("a.example"),
            Some("fc00::4".parse().unwrap())
        );
        assert_eq!(
            pool.allocate_v6("b.example"),
            Some("fc00::6".parse().unwrap())
        );
        assert_eq!(
            pool.allocate_v4("b.example"),
            Some(Ipv4Addr::new(198, 18, 0, 6))
        );
        assert_eq!(
            pool.peek("fc00::4".parse::<Ipv6Addr>().unwrap()).as_deref(),
            Some("a.example")
        );
        assert_eq!(pool.peek(orphan_v6), None);
    }

    #[test]
    fn lazy_cursor_and_clock_protects_hot_domains_across_v4_and_v6() {
        // `/29` without extra reservations has 3 usable offsets: 4, 5, 6.
        let v4_cidr: Ipv4Cidr = "198.18.0.0/29".parse().unwrap();
        let pool = FakeIpPool::new(v4_cidr, default_v6(), &[], temp_snapshot_path()).unwrap();

        let hot_v4 = pool.allocate_v4("hot.example").unwrap();
        let hot_v6 = pool.allocate_v6("hot.example").unwrap();
        let cold1_v4 = pool.allocate_v4("cold1.example").unwrap();
        let warm_v4 = pool.allocate_v4("warm.example").unwrap();
        assert_eq!(hot_v4, Ipv4Addr::new(198, 18, 0, 4));
        assert_eq!(hot_v6, "fc00::4".parse::<Ipv6Addr>().unwrap());
        assert_eq!(cold1_v4, Ipv4Addr::new(198, 18, 0, 5));
        assert_eq!(warm_v4, Ipv4Addr::new(198, 18, 0, 6));

        // Reset `hot`'s `used` bit via full wrap, then refresh `hot` ONLY via IPv6 `lookup(hot_v6)`
        // to prove IPv6 traffic protects the shared slot from CLOCK eviction.
        assert_eq!(pool.lookup(hot_v6).as_deref(), Some("hot.example"));

        let new1_v4 = pool.allocate_v4("new1.example").unwrap();
        assert_eq!(new1_v4, cold1_v4);
        assert_eq!(pool.peek(hot_v4).as_deref(), Some("hot.example"));
        assert_eq!(pool.peek(hot_v6).as_deref(), Some("hot.example"));
        assert_eq!(
            pool.peek("fc00::5".parse::<Ipv6Addr>().unwrap()).as_deref(),
            Some("new1.example")
        );

        // Refresh `warm.example` via `allocate_v6` and `hot.example` via `lookup(hot_v6)`:
        // cursor at 2 clears `warm` and `hot`, then evicts `new1` at index 1.
        assert_eq!(
            pool.allocate_v6("warm.example"),
            Some("fc00::6".parse().unwrap())
        );
        assert_eq!(pool.lookup(hot_v6).as_deref(), Some("hot.example"));
        let new2_v4 = pool.allocate_v4("new2.example").unwrap();
        assert_eq!(new2_v4, new1_v4);
        assert_eq!(pool.peek(hot_v4).as_deref(), Some("hot.example"));
        assert_eq!(pool.peek(warm_v4).as_deref(), Some("warm.example"));
        assert_eq!(pool.peek(new2_v4).as_deref(), Some("new2.example"));

        // Evicted `cold1.example` reallocates cleanly on next query without stale mapping.
        assert_eq!(pool.lookup(hot_v4).as_deref(), Some("hot.example"));
        let cold1_re = pool.allocate_v4("cold1.example").unwrap();
        assert_eq!(cold1_re, warm_v4);
        assert_eq!(pool.peek(hot_v4).as_deref(), Some("hot.example"));

        // When every entry has `used == true`, CLOCK sweeps one full cycle and evicts `cursor`.
        assert_eq!(pool.lookup(hot_v4).as_deref(), Some("hot.example"));
        assert_eq!(pool.lookup(new2_v4).as_deref(), Some("new2.example"));
        assert_eq!(pool.lookup(cold1_re).as_deref(), Some("cold1.example"));
        let wrapped_v4 = pool.allocate_v4("wrapped.example").unwrap();
        assert_eq!(wrapped_v4, hot_v4);
        assert_eq!(pool.peek(hot_v6).as_deref(), Some("wrapped.example"));
    }

    #[test]
    fn case_folding_trailing_dot_and_invalid_hosts() {
        let v4_cidr: Ipv4Cidr = "198.18.0.0/24".parse().unwrap();
        let pool = FakeIpPool::new(v4_cidr, default_v6(), &[], temp_snapshot_path()).unwrap();

        let v4 = pool.allocate_v4("GitHub.COM.").unwrap();
        assert_eq!(pool.allocate_v4("github.com"), Some(v4));
        assert_eq!(
            pool.allocate_v6("GITHUB.COM"),
            Some("fc00::4".parse().unwrap())
        );
        assert_eq!(pool.peek(v4).as_deref(), Some("github.com"));

        // Exact 253-byte mixed-case domain is accepted; 254 bytes is rejected.
        let max_valid = format!(
            "{}.{}.{}.{}",
            "A".repeat(63),
            "b".repeat(63),
            "C".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_valid.len(), 253);
        let max_ip = pool.allocate_v4(&max_valid).unwrap();
        assert_eq!(
            pool.peek(max_ip).as_deref(),
            Some(max_valid.to_ascii_lowercase().as_str())
        );

        let over_max = format!("{max_valid}x");
        assert_eq!(over_max.len(), 254);

        for invalid in [
            "",
            ".",
            "bad..example",
            "127.0.0.1",
            "::1",
            "[::1]",
            "bad\thost.com",
            "bad host.com",
            &"a".repeat(64),
            over_max.as_str(),
        ] {
            assert!(
                pool.allocate_v4(invalid).is_none(),
                "should reject v4 {invalid:?}"
            );
            assert!(
                pool.allocate_v6(invalid).is_none(),
                "should reject v6 {invalid:?}"
            );
        }
    }

    #[test]
    fn snapshot_roundtrip_and_dirty_short_circuit() {
        let mut rnd = [0u8; 4];
        rand::fill(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "rabbit_fakeip_test_{}_{:08x}",
            std::process::id(),
            u32::from_ne_bytes(rnd)
        ));
        let snap_path = dir.join("fakeip.snapshot");

        let v4_cidr: Ipv4Cidr = "198.18.0.0/29".parse().unwrap();

        // Missing file on `new` is a no-op, and saving an empty clean pool creates nothing.
        let pool = FakeIpPool::new(v4_cidr, default_v6(), &[], &snap_path).unwrap();
        pool.save_snapshot().unwrap();
        assert!(!snap_path.exists());

        let ip_a = pool.allocate_v4("alpha.example").unwrap();
        let ip_b = pool.allocate_v4("beta.example").unwrap();
        let ip_c = pool.allocate_v4("gamma.example").unwrap();
        assert_eq!(ip_b, Ipv4Addr::new(198, 18, 0, 5));
        // Mark `alpha` and `beta` as used (via v4 and paired v6) so `gamma` remains cold.
        assert_eq!(pool.lookup(ip_a).as_deref(), Some("alpha.example"));
        assert_eq!(
            pool.lookup("fc00::5".parse::<Ipv6Addr>().unwrap())
                .as_deref(),
            Some("beta.example")
        );

        pool.save_snapshot().unwrap();
        let saved = fs::read(&snap_path).unwrap();

        // Replace file contents with sentinel while `!dirty` -> `save_snapshot` must short-circuit.
        fs::write(&snap_path, "# untouched sentinel\n").unwrap();
        assert_eq!(pool.lookup(ip_c).as_deref(), Some("gamma.example"));
        assert_eq!(pool.allocate_v4("alpha.example"), Some(ip_a));
        assert_eq!(
            pool.allocate_v6("alpha.example"),
            Some("fc00::4".parse().unwrap())
        );
        pool.save_snapshot().unwrap();
        assert_eq!(
            fs::read_to_string(&snap_path).unwrap(),
            "# untouched sentinel\n"
        );

        // Inject comments, reserved/out-of-range/duplicate/malformed lines, and non-UTF-8 bytes.
        let mut raw = b"# comment header\n\n".to_vec();
        raw.extend_from_slice(&saved);
        raw.extend_from_slice(b"198.18.0.1\treserved.example\n");
        raw.extend_from_slice(b"10.0.0.1\toutside.example\n");
        raw.extend_from_slice(b"198.18.0.4\tduplicate-ip.example\n");
        raw.extend_from_slice(b"corrupted_line_without_tab\n");
        raw.extend_from_slice(b"\xff\xfe\tnon_utf8.example\n");
        fs::write(&snap_path, raw).unwrap();

        let restored = FakeIpPool::new(v4_cidr, default_v6(), &[], &snap_path).unwrap();
        assert_eq!(restored.peek(ip_a).as_deref(), Some("alpha.example"));
        assert_eq!(
            restored
                .peek("fc00::4".parse::<Ipv6Addr>().unwrap())
                .as_deref(),
            Some("alpha.example")
        );
        assert_eq!(
            restored
                .peek("fc00::5".parse::<Ipv6Addr>().unwrap())
                .as_deref(),
            Some("beta.example")
        );
        assert_eq!(
            restored
                .peek("fc00::6".parse::<Ipv6Addr>().unwrap())
                .as_deref(),
            Some("gamma.example")
        );

        // Skipping dirty/corrupted lines marks `restored` dirty so `save_snapshot` compacts it cleanly.
        restored.save_snapshot().unwrap();
        assert_eq!(fs::read(&snap_path).unwrap(), saved);

        // Cold `gamma.example` was serialized ahead of hot `alpha`/`beta`, so it is evicted first.
        let evicted_ip = restored.allocate_v4("delta.example").unwrap();
        assert_eq!(evicted_ip, ip_c);
        assert_eq!(
            restored
                .peek("fc00::6".parse::<Ipv6Addr>().unwrap())
                .as_deref(),
            Some("delta.example")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
