use std::io;
use std::net::SocketAddr;

use futures_util::future::try_join;

use crate::cipher::Key;
use crate::config::{self, Mode};
use crate::{tcp, udp};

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
        match self.mode {
            Mode::TcpOnly => {
                tcp::client::serve(
                    self.local_addr,
                    self.server_addr,
                    self.key,
                    self.udp_associate_addr,
                )
                .await
            }
            Mode::UdpOnly => udp::client::serve(self.local_addr, self.server_addr, self.key).await,
            Mode::TcpAndUdp => {
                let udp_addr = self.udp_associate_addr.unwrap_or(self.local_addr);
                let tcp_task = awak::spawn(tcp::client::serve(
                    self.local_addr,
                    self.server_addr,
                    self.key.clone(),
                    Some(udp_addr),
                ));
                let udp_task = awak::spawn(udp::client::serve(
                    self.local_addr,
                    self.server_addr,
                    self.key,
                ));
                try_join(tcp_task, udp_task).await?;
                Ok(())
            }
        }
    }
}
