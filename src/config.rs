use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cipher::Method;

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

/// Server-side Shadowsocks listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub local_addr: SocketAddr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub mode: Mode,
}

/// Client-side local SOCKS5 + HTTP proxy listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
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

impl Config {
    pub fn new<P: AsRef<Path>>(path: P) -> io::Result<Config> {
        if !path.as_ref().exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{:?} does not exist", path.as_ref()),
            ));
        }
        let contents = fs::read_to_string(path)?;
        toml::from_str(&contents).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Mode};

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
        assert_eq!(
            cli.udp_associate_addr,
            Some("0.0.0.0:2080".parse().unwrap())
        );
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
