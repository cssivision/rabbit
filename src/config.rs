use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

use crate::cipher::Method;

const MIN_IPV6_MTU: u16 = 1280;

fn default_tun_mtu() -> u16 {
    1400
}

fn deserialize_tun_mtu<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mtu = u16::deserialize(deserializer)?;
    if mtu < MIN_IPV6_MTU {
        return Err(serde::de::Error::custom(format!(
            "tun.mtu ({mtu}) must be >= {MIN_IPV6_MTU} (IPv6 minimum link MTU)"
        )));
    }
    Ok(mtu)
}

fn default_v4_cidr() -> Ipv4Cidr {
    Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15)
}

fn default_v6_cidr() -> Ipv6Cidr {
    Ipv6Cidr::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 18)
}

fn default_dns_upstream() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(223, 5, 5, 5), 53))
}

fn default_fake_ip_snapshot() -> PathBuf {
    PathBuf::from("fakeip.db")
}

fn default_base_dir() -> PathBuf {
    PathBuf::from(".")
}

/// Top-level TOML configuration; may enable client listeners, server relays, or both.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: Option<Vec<Server>>,
    pub client: Option<Vec<Client>>,
}

/// Relay mode enabled on a client or server listener.
#[derive(Default, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// TCP stream relay only.
    #[default]
    TcpOnly,
    /// UDP datagram relay only.
    UdpOnly,
    /// Both TCP and UDP relays on the same socket address.
    TcpAndUdp,
}

/// Server-side tunnel listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub local_addr: SocketAddr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub mode: Mode,
}

/// Client-side local SOCKS5/HTTP proxy and/or TUN listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Client {
    #[serde(default)]
    pub local_addr: Option<SocketAddr>,
    pub server_addr: SocketAddr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub udp_associate_addr: Option<SocketAddr>,
    #[serde(default)]
    pub tun: Option<TunConfig>,
}

/// Client-side dual-stack TUN data-plane and routing configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct TunConfig {
    #[serde(default = "default_tun_mtu", deserialize_with = "deserialize_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_v4_cidr", with = "cidr_serde")]
    pub ipv4_cidr: Ipv4Cidr,
    #[serde(default = "default_v6_cidr", with = "cidr_serde")]
    pub ipv6_cidr: Ipv6Cidr,
    #[serde(default = "default_dns_upstream")]
    pub dns_upstream: SocketAddr,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub geoip_db: Option<PathBuf>,
    #[serde(default)]
    pub asn_db: Option<PathBuf>,
    #[serde(default = "default_fake_ip_snapshot")]
    pub fake_ip_snapshot: PathBuf,
    #[serde(skip, default = "default_base_dir")]
    pub(crate) base_dir: PathBuf,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            mtu: default_tun_mtu(),
            ipv4_cidr: default_v4_cidr(),
            ipv6_cidr: default_v6_cidr(),
            dns_upstream: default_dns_upstream(),
            rules: Vec::new(),
            geoip_db: None,
            asn_db: None,
            fake_ip_snapshot: default_fake_ip_snapshot(),
            base_dir: default_base_dir(),
        }
    }
}

impl TunConfig {
    fn resolve_paths(&mut self, base_dir: &Path) {
        self.base_dir = base_dir.to_path_buf();
        if self.fake_ip_snapshot.is_relative() {
            self.fake_ip_snapshot = base_dir.join(&self.fake_ip_snapshot);
        }
        for slot in [&mut self.geoip_db, &mut self.asn_db] {
            if let Some(p) = slot
                && p.is_relative()
            {
                *p = base_dir.join(&*p);
            }
        }
    }
}

mod cidr_serde {
    use std::fmt;
    use std::str::FromStr;

    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<T, S>(value: &T, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: fmt::Display,
        S: Serializer,
    {
        serializer.collect_str(value)
    }

    pub(super) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
    where
        T: FromStr,
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse()
            .map_err(|_| de::Error::custom(format!("invalid CIDR {raw:?}")))
    }
}

impl Config {
    pub fn new<P: AsRef<Path>>(path: P) -> io::Result<Config> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{path:?} does not exist"),
            ));
        }
        let contents = fs::read_to_string(path)?;
        let mut cfg: Config =
            toml::from_str(&contents).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Some(clients) = &mut cfg.client {
            for cli in clients {
                if let Some(tun) = &mut cli.tun {
                    tun.resolve_paths(base_dir);
                }
            }
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Config, Mode, TunConfig};

    fn parse_server_mode(extra: &str) -> Result<Mode, toml::de::Error> {
        let raw = format!(
            "[[server]]\nlocal_addr = \"127.0.0.1:9006\"\npassword = \"password\"\n\
             method = \"aes-128-gcm\"\n{extra}"
        );
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg.server.unwrap().pop().unwrap().mode)
    }

    fn parse_client_mode(extra: &str) -> Result<Mode, toml::de::Error> {
        let raw = format!(
            "[[client]]\nlocal_addr = \"127.0.0.1:1080\"\nserver_addr = \"127.0.0.1:9006\"\n\
             password = \"password\"\nmethod = \"aes-128-gcm\"\n{extra}"
        );
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg.client.unwrap().pop().unwrap().mode)
    }

    #[test]
    fn mode_defaults_to_tcp_only_and_accepts_all_variants() {
        for parse in [parse_server_mode, parse_client_mode] {
            assert_eq!(parse("").unwrap(), Mode::TcpOnly);
            assert_eq!(parse("mode = \"tcp_only\"").unwrap(), Mode::TcpOnly);
            assert_eq!(parse("mode = \"udp_only\"").unwrap(), Mode::UdpOnly);
            assert_eq!(parse("mode = \"tcp_and_udp\"").unwrap(), Mode::TcpAndUdp);
            assert!(parse("mode = \"quic\"").is_err());
        }

        let raw = "[[client]]\nlocal_addr = \"0.0.0.0:1080\"\nserver_addr = \"127.0.0.1:9006\"\n\
                   password = \"password\"\nmethod = \"aes-128-gcm\"\n\
                   mode = \"tcp_and_udp\"\nudp_associate_addr = \"0.0.0.0:2080\"\n";
        let cfg: Config = toml::from_str(raw).unwrap();
        let cli = cfg.client.unwrap().pop().unwrap();
        assert_eq!(cli.local_addr, Some("0.0.0.0:1080".parse().unwrap()));
        assert_eq!(
            cli.udp_associate_addr,
            Some("0.0.0.0:2080".parse().unwrap())
        );
        assert!(cli.tun.is_none());
    }

    #[test]
    fn tun_config_defaults_and_relative_path_normalization() {
        let raw = "[[client]]\nserver_addr = \"127.0.0.1:9006\"\n\
                   password = \"password\"\nmethod = \"aes-128-gcm\"\n\
                   [client.tun]\n\
                   geoip_db = \"rules/Country.mmdb\"\n\
                   asn_db = \"/etc/rabbit/ASN.mmdb\"\n\
                   rules = [\"RULE-SET,sets/direct.list,DIRECT\", \"FINAL,PROXY\"]\n";
        let mut cfg: Config = toml::from_str(raw).unwrap();
        let cli = cfg.client.as_mut().unwrap().pop().unwrap();
        assert!(cli.local_addr.is_none());

        let mut tun = cli.tun.unwrap();
        let def = TunConfig::default();
        assert_eq!(tun.mtu, def.mtu);
        assert_eq!(tun.ipv4_cidr, def.ipv4_cidr);
        assert_eq!(tun.ipv6_cidr, def.ipv6_cidr);
        assert_eq!(tun.dns_upstream, def.dns_upstream);
        assert_eq!(tun.fake_ip_snapshot, PathBuf::from("fakeip.db"));
        assert_eq!(tun.base_dir, PathBuf::from("."));

        tun.resolve_paths(Path::new("/etc/rabbit"));
        assert_eq!(tun.base_dir, PathBuf::from("/etc/rabbit"));
        assert_eq!(tun.fake_ip_snapshot, PathBuf::from("/etc/rabbit/fakeip.db"));
        assert_eq!(
            tun.geoip_db,
            Some(PathBuf::from("/etc/rabbit/rules/Country.mmdb"))
        );
        assert_eq!(tun.asn_db, Some(PathBuf::from("/etc/rabbit/ASN.mmdb")));
        assert_eq!(tun.rules[0], "RULE-SET,sets/direct.list,DIRECT");

        let unknown_field = "[[client]]\nserver_addr = \"127.0.0.1:9006\"\n\
                             password = \"p\"\nmethod = \"aes-128-gcm\"\n\
                             [client.tun]\nauto_route = true\n";
        assert!(toml::from_str::<Config>(unknown_field).is_err());

        let bad_cidr = "[[client]]\nserver_addr = \"127.0.0.1:9006\"\n\
                        password = \"p\"\nmethod = \"aes-128-gcm\"\n\
                        [client.tun]\nipv4_cidr = \"198.18.0.1\"\n";
        assert!(toml::from_str::<Config>(bad_cidr).is_err());

        let bad_mtu = "[[client]]\nserver_addr = \"127.0.0.1:9006\"\n\
                       password = \"p\"\nmethod = \"aes-128-gcm\"\n\
                       [client.tun]\nmtu = 1200\n";
        assert!(toml::from_str::<Config>(bad_mtu).is_err());
    }

    #[test]
    fn unknown_fields_and_removed_redir_are_rejected() {
        let with_redir = "[[redir]]\nlocal_addr = \"127.0.0.1:6010\"\n\
                          server_addr = \"127.0.0.1:9006\"\npassword = \"p\"\nmethod = \"aes-128-gcm\"\n";
        assert!(toml::from_str::<Config>(with_redir).is_err());
    }

    #[test]
    fn example_config_parses() {
        let cfg = Config::new("config.toml").unwrap();
        assert!(!cfg.client.unwrap().is_empty());
        assert!(!cfg.server.unwrap().is_empty());
    }
}
