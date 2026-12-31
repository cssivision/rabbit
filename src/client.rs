use std::io;
use std::net::SocketAddr;

use futures_util::future::try_join;

use crate::cipher::Key;
use crate::config::{self, Mode};
use crate::{raise_nofile_limit, tcp, udp};

pub struct Client {
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    mode: Mode,
    udp_associate_addr: Option<SocketAddr>,
    key: Key,
}

impl Client {
    pub fn new(cfg: &config::Client) -> io::Result<Self> {
        Ok(Self {
            local_addr: cfg.local_addr,
            server_addr: cfg.server_addr,
            mode: cfg.mode,
            udp_associate_addr: cfg.udp_associate_addr,
            key: Key::new(cfg.method, &cfg.password)?,
        })
    }

    pub async fn serve(self) -> io::Result<()> {
        raise_nofile_limit();
        match self.mode {
            Mode::TcpOnly => {
                let dialer = tcp::client::Dialer::new(self.server_addr, self.key);
                tcp::client::serve(self.local_addr, dialer, self.udp_associate_addr).await
            }
            Mode::UdpOnly => {
                let dialer = udp::client::Dialer::new(self.server_addr, self.key);
                udp::client::serve(self.local_addr, dialer).await
            }
            Mode::TcpAndUdp => {
                let udp_addr = self.udp_associate_addr.unwrap_or(self.local_addr);
                let tcp_dialer = tcp::client::Dialer::new(self.server_addr, self.key.clone());
                let udp_dialer = udp::client::Dialer::new(self.server_addr, self.key);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Method;

    #[test]
    fn validates_key_on_construction() {
        let ok = config::Client {
            local_addr: "127.0.0.1:1080".parse().unwrap(),
            server_addr: "127.0.0.1:8388".parse().unwrap(),
            password: "pw".to_owned(),
            method: Method::Aes128Gcm,
            mode: Mode::TcpAndUdp,
            udp_associate_addr: None,
        };
        assert!(Client::new(&ok).is_ok());

        let bad_aead2022 = config::Client {
            method: Method::Blake3Aes128Gcm,
            password: "not-valid-base64-key".to_owned(),
            ..ok
        };
        assert!(Client::new(&bad_aead2022).is_err());
    }
}
