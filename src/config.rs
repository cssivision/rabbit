use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, de};
use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

use crate::cipher::Method;
use crate::consts;

fn default_tun_mtu() -> u16 {
    consts::DEFAULT_TUN_MTU
}

fn deserialize_tun_mtu<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let mtu = u16::deserialize(deserializer)?;
    if mtu < consts::MIN_IPV6_MTU {
        return Err(de::Error::custom(format!(
            "tun.mtu ({mtu}) must be >= {} (IPv6 minimum link MTU)",
            consts::MIN_IPV6_MTU,
        )));
    }
    Ok(mtu)
}

fn default_ipv4_cidr() -> Ipv4Cidr {
    Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15)
}

fn default_ipv6_cidr() -> Ipv6Cidr {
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
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: Option<Vec<Server>>,
    pub client: Option<Vec<Client>>,
}

/// Relay mode enabled on a client or server listener.
#[derive(Default, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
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

impl Mode {
    pub const fn has_tcp(self) -> bool {
        matches!(self, Self::TcpOnly | Self::TcpAndUdp)
    }

    pub const fn has_udp(self) -> bool {
        matches!(self, Self::UdpOnly | Self::TcpAndUdp)
    }
}

/// Server-side tunnel listener configuration.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub local_addr: SocketAddr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub mode: Mode,
}

/// Client-side local SOCKS5/HTTP proxy listener configuration.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub local_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub udp_associate_addr: Option<SocketAddr>,
}

/// Top-level TOML configuration for `rabbit_tun_start` (`NEPacketTunnelProvider`).
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct TunClient {
    pub(crate) server_addr: SocketAddr,
    pub(crate) password: String,
    pub(crate) method: Method,
    #[serde(default)]
    pub(crate) mode: Mode,
    #[serde(default)]
    pub(crate) tun: TunConfig,
}

impl TunClient {
    pub(crate) fn from_file(path: &Path, mtu_override: u16) -> io::Result<Self> {
        if !path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("config_path {path:?} is not an existing file"),
            ));
        }
        let raw = fs::read_to_string(path)?;
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if mtu_override > 0 {
            if mtu_override < consts::MIN_IPV6_MTU {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "tun.mtu ({mtu_override}) must be >= {} (IPv6 minimum link MTU)",
                        consts::MIN_IPV6_MTU,
                    ),
                ));
            }
            cfg.tun.mtu = mtu_override;
        }
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        cfg.tun.resolve_paths(base_dir);
        Ok(cfg)
    }
}

/// Dual-stack TUN data-plane and routing configuration.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct TunConfig {
    #[serde(default = "default_tun_mtu", deserialize_with = "deserialize_tun_mtu")]
    pub(crate) mtu: u16,
    #[serde(default = "default_ipv4_cidr", with = "cidr_serde")]
    pub(crate) ipv4_cidr: Ipv4Cidr,
    #[serde(default = "default_ipv6_cidr", with = "cidr_serde")]
    pub(crate) ipv6_cidr: Ipv6Cidr,
    #[serde(default = "default_dns_upstream")]
    pub(crate) dns_upstream: SocketAddr,
    #[serde(default)]
    pub(crate) rules: Vec<String>,
    #[serde(default)]
    pub(crate) geoip_db: Option<PathBuf>,
    #[serde(default)]
    pub(crate) asn_db: Option<PathBuf>,
    #[serde(default = "default_fake_ip_snapshot")]
    pub(crate) fake_ip_snapshot: PathBuf,
    #[serde(skip, default = "default_base_dir")]
    pub(crate) base_dir: PathBuf,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            mtu: default_tun_mtu(),
            ipv4_cidr: default_ipv4_cidr(),
            ipv6_cidr: default_ipv6_cidr(),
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
    pub(crate) fn resolve_paths(&mut self, base_dir: &Path) {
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
    use std::str::FromStr;

    use serde::{Deserialize, Deserializer, de};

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
    pub fn from_file<P: AsRef<Path>>(path: P) -> io::Result<Config> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{path:?} does not exist"),
            ));
        }
        let contents = fs::read_to_string(path)?;
        toml::from_str(&contents).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{Config, Mode, TunClient, TunConfig};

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
        assert_eq!(cli.local_addr, "0.0.0.0:1080".parse().unwrap());
        assert_eq!(
            cli.udp_associate_addr,
            Some("0.0.0.0:2080".parse().unwrap())
        );
    }

    #[test]
    fn tun_config_defaults_and_relative_path_normalization() {
        let raw = "geoip_db = \"rules/Country.mmdb\"\n\
                   asn_db = \"/etc/rabbit/ASN.mmdb\"\n\
                   rules = [\"RULE-SET,sets/direct.list,DIRECT\", \"FINAL,PROXY\"]\n";
        let mut tun: TunConfig = toml::from_str(raw).unwrap();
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

        assert!(toml::from_str::<TunConfig>("auto_route = true\n").is_err());
        assert!(toml::from_str::<TunConfig>("ipv4_cidr = \"198.18.0.1\"\n").is_err());
        assert!(toml::from_str::<TunConfig>("mtu = 1200\n").is_err());
    }

    #[test]
    fn unknown_fields_and_removed_redir_and_tun_are_rejected() {
        let with_redir = "[[redir]]\nlocal_addr = \"127.0.0.1:6010\"\n\
                          server_addr = \"127.0.0.1:9006\"\npassword = \"p\"\nmethod = \"aes-128-gcm\"\n";
        assert!(toml::from_str::<Config>(with_redir).is_err());

        let with_tun = "[[client]]\nlocal_addr = \"127.0.0.1:1080\"\nserver_addr = \"127.0.0.1:9006\"\n\
                        password = \"p\"\nmethod = \"aes-128-gcm\"\n[client.tun]\nmtu = 1400\n";
        assert!(toml::from_str::<Config>(with_tun).is_err());

        let missing_local_addr = "[[client]]\nserver_addr = \"127.0.0.1:9006\"\n\
                                  password = \"p\"\nmethod = \"aes-128-gcm\"\n";
        assert!(toml::from_str::<Config>(missing_local_addr).is_err());
    }

    #[test]
    fn example_config_parses() {
        let cfg = Config::from_file("config.toml").unwrap();
        assert!(!cfg.client.unwrap().is_empty());
        assert!(!cfg.server.unwrap().is_empty());
    }

    #[test]
    fn tun_client_from_file_derives_parent_base_dir_and_validates_mtu() {
        let dir = std::env::temp_dir().join(format!("rabbit_tun_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("tun.toml");
        fs::write(
            &cfg_path,
            "server_addr = \"127.0.0.1:8388\"\npassword = \"secret\"\nmethod = \"aes-128-gcm\"\n\
             [tun]\ngeoip_db = \"Country.mmdb\"\n",
        )
        .unwrap();

        let cfg = TunClient::from_file(&cfg_path, 1450).unwrap();
        assert_eq!(cfg.tun.mtu, 1450);
        assert_eq!(cfg.tun.base_dir, dir);
        assert_eq!(cfg.tun.fake_ip_snapshot, dir.join("fakeip.db"));
        assert_eq!(cfg.tun.geoip_db, Some(dir.join("Country.mmdb")));

        assert!(TunClient::from_file(&cfg_path, 500).is_err());
        assert!(TunClient::from_file(&dir, 0).is_err());
        assert!(TunClient::from_file(&dir.join("missing.toml"), 0).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
