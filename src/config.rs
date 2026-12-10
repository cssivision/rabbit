use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cipher::Method;

/// Top-level TOML configuration; may enable client listeners, server relays, or both.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: Option<Vec<Server>>,
    pub client: Option<Vec<Client>>,
}

/// Transport mode enabled on a server listener.
#[derive(Default, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Stream transports: TCP streams and Unix domain streams.
    #[default]
    Stream,
    /// Packet transports: UDP datagrams.
    Packet,
    /// Both stream and packet relays on the same socket address.
    Both,
}

/// Server-side Shadowsocks listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub local_addr: Addr,
    pub password: String,
    pub method: Method,
    #[serde(default)]
    pub transport: Transport,
}

/// Client-side local SOCKS5 + HTTP proxy listener configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub local_addr: Addr,
    pub server_addr: SocketAddr,
    pub password: String,
    pub method: Method,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum Addr {
    Socket(SocketAddr),
    Path(PathBuf),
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
    use super::{Config, Transport};

    fn parse_server_transport(extra: &str) -> Result<Transport, toml::de::Error> {
        let raw = format!(
            "[[server]]\nlocal_addr = \"127.0.0.1:9006\"\npassword = \"password\"\n\
             method = \"aes-128-gcm\"\n{extra}"
        );
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg.server.unwrap().pop().unwrap().transport)
    }

    #[test]
    fn transport_defaults_to_stream_and_accepts_stream_packet_both() {
        assert_eq!(parse_server_transport("").unwrap(), Transport::Stream);
        assert_eq!(
            parse_server_transport("transport = \"stream\"").unwrap(),
            Transport::Stream
        );
        assert_eq!(
            parse_server_transport("transport = \"packet\"").unwrap(),
            Transport::Packet
        );
        assert_eq!(
            parse_server_transport("transport = \"both\"").unwrap(),
            Transport::Both
        );
        assert!(parse_server_transport("transport = \"quic\"").is_err());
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
