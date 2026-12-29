use std::io;
use std::net::SocketAddr;

use futures_util::future::try_join;

use crate::cipher::Key;
use crate::config::{self, Mode, TunConfig};
use crate::net::Connector;
use crate::{tcp, tun, udp};

struct Local {
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    mode: Mode,
    udp_associate_addr: Option<SocketAddr>,
    key: Key,
    connector: Connector,
}

impl Local {
    async fn serve(self) -> io::Result<()> {
        match self.mode {
            Mode::TcpOnly => {
                let dialer =
                    tcp::client::Dialer::with_connector(self.server_addr, self.key, self.connector);
                tcp::client::serve(self.local_addr, dialer, self.udp_associate_addr).await
            }
            Mode::UdpOnly => {
                let dialer =
                    udp::client::Dialer::with_connector(self.server_addr, self.key, self.connector);
                udp::client::serve(self.local_addr, dialer).await
            }
            Mode::TcpAndUdp => {
                let udp_addr = self.udp_associate_addr.unwrap_or(self.local_addr);
                let tcp_dialer = tcp::client::Dialer::with_connector(
                    self.server_addr,
                    self.key.clone(),
                    self.connector.clone(),
                );
                let udp_dialer =
                    udp::client::Dialer::with_connector(self.server_addr, self.key, self.connector);
                let tcp_task = awak::spawn(tcp::client::serve(
                    self.local_addr,
                    tcp_dialer,
                    Some(udp_addr),
                ));
                let udp_task = awak::spawn(udp::client::serve(self.local_addr, udp_dialer));
                try_join(tcp_task, udp_task).await?;
                Ok(())
            }
        }
    }
}

struct Tun {
    cfg: TunConfig,
    server_addr: SocketAddr,
    mode: Mode,
    key: Key,
    connector: Connector,
}

impl Tun {
    async fn serve(self) -> io::Result<()> {
        tun::serve(
            self.cfg,
            self.server_addr,
            self.mode,
            self.key,
            self.connector,
        )
        .await
    }
}

pub struct Client {
    local: Option<Local>,
    tun: Option<Tun>,
}

impl Client {
    pub fn new(cfg: &config::Client) -> io::Result<Self> {
        if cfg.local_addr.is_none() && cfg.tun.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "client requires `local_addr` or `[client.tun]`",
            ));
        }
        let key = Key::new(cfg.method, &cfg.password)?;
        let connector = Connector::direct();
        let tun = cfg.tun.as_ref().map(|tun_cfg| Tun {
            cfg: tun_cfg.clone(),
            server_addr: cfg.server_addr,
            mode: cfg.mode,
            key: key.clone(),
            connector: connector.clone(),
        });
        let local = cfg.local_addr.map(|local_addr| Local {
            local_addr,
            server_addr: cfg.server_addr,
            mode: cfg.mode,
            udp_associate_addr: cfg.udp_associate_addr,
            key,
            connector,
        });
        Ok(Self { local, tun })
    }

    pub async fn serve(self) -> io::Result<()> {
        match (self.local, self.tun) {
            (Some(local), None) => local.serve().await,
            (None, Some(tun)) => tun.serve().await,
            (Some(local), Some(tun)) => {
                let local_task = awak::spawn(local.serve());
                let tun_task = awak::spawn(tun.serve());
                try_join(local_task, tun_task).await?;
                Ok(())
            }
            (None, None) => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Method;

    #[test]
    fn rejects_empty_endpoints() {
        let base = config::Client {
            local_addr: None,
            server_addr: "127.0.0.1:8388".parse().unwrap(),
            password: "pw".to_owned(),
            method: Method::Aes128Gcm,
            mode: Mode::TcpAndUdp,
            udp_associate_addr: None,
            tun: None,
        };
        assert!(Client::new(&base).is_err());
        assert!(
            Client::new(&config::Client {
                tun: Some(TunConfig::default()),
                ..base
            })
            .is_ok()
        );
    }

    #[test]
    fn local_and_tun_share_connector() {
        use std::num::NonZeroU32;

        let cfg = config::Client {
            local_addr: Some("127.0.0.1:1080".parse().unwrap()),
            server_addr: "127.0.0.1:8388".parse().unwrap(),
            password: "pw".to_owned(),
            method: Method::Aes128Gcm,
            mode: Mode::TcpAndUdp,
            udp_associate_addr: None,
            tun: Some(TunConfig::default()),
        };
        let client = Client::new(&cfg).unwrap();
        let local = client.local.as_ref().unwrap();
        let tun = client.tun.as_ref().unwrap();
        assert_eq!(local.connector.generation(), 0);
        assert_eq!(tun.connector.generation(), 0);

        assert!(local.connector.set_interface_index(NonZeroU32::new(7)));
        assert_eq!(tun.connector.generation(), 1);
    }
}
