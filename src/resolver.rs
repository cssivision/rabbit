use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use awak::time::timeout;
use dns_resolver::{IpStrategy, ResolvConf, Resolver};
use rand::{RngExt, rng};

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);

static GLOBAL_RESOLVER: OnceLock<Resolver> = OnceLock::new();

fn new_resolver() -> Resolver {
    let mut conf = ResolvConf::default();
    conf.options.ip_strategy = IpStrategy::Ipv4Only;
    Resolver::from_conf(conf)
}

pub async fn resolve(host: &str) -> io::Result<IpAddr> {
    if let Ok(addr) = IpAddr::from_str(host) {
        return Ok(addr);
    }
    let resolver = GLOBAL_RESOLVER.get_or_init(new_resolver);
    let results = timeout(RESOLVE_TIMEOUT, resolver.lookup_host(host))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, format!("resolve {host} timeout"))
        })??;
    if !results.is_empty() {
        let mut r = rng();
        let index = r.random_range(0..results.len());
        return Ok(results[index]);
    }
    Err(io::Error::other("resolve fail"))
}
