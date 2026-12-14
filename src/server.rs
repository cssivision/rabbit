use std::io;
use std::net::SocketAddr;

use futures_util::future::try_join;

use crate::cipher::Key;
use crate::config::{self, Mode};
use crate::{tcp, udp};

pub struct Server {
    local_addr: SocketAddr,
    mode: Mode,
    key: Key,
}

impl Server {
    pub fn new(cfg: &config::Server) -> io::Result<Self> {
        Ok(Self {
            local_addr: cfg.local_addr,
            mode: cfg.mode,
            key: Key::new(cfg.method, &cfg.password)?,
        })
    }

    pub async fn serve(self) -> io::Result<()> {
        match self.mode {
            Mode::TcpOnly => tcp::serve(self.local_addr, self.key).await,
            Mode::UdpOnly => udp::serve(self.local_addr, self.key).await,
            Mode::TcpAndUdp => {
                let tcp_task = awak::spawn(tcp::serve(self.local_addr, self.key.clone()));
                let udp_task = awak::spawn(udp::serve(self.local_addr, self.key));
                try_join(tcp_task, udp_task).await?;
                Ok(())
            }
        }
    }
}
