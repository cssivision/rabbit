use std::io;
use std::net::SocketAddr;

use futures_util::future::try_join;

use crate::cipher::Key;
use crate::config::{self, Addr, Transport};
use crate::{tcp, udp};

enum Mode {
    Stream(Addr),
    Packet(SocketAddr),
    Both(SocketAddr),
}

pub struct Server {
    mode: Mode,
    key: Key,
}

impl Server {
    pub fn new(cfg: &config::Server) -> io::Result<Self> {
        let key = Key::new(cfg.method, &cfg.password)?;
        let mode = match (cfg.transport, &cfg.local_addr) {
            (Transport::Stream, addr) => Mode::Stream(addr.clone()),
            (Transport::Packet, Addr::Socket(addr)) => Mode::Packet(*addr),
            (Transport::Both, Addr::Socket(addr)) => Mode::Both(*addr),
            (Transport::Packet | Transport::Both, Addr::Path(path)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("UDP transport cannot bind unix path {path:?}"),
                ));
            }
        };
        Ok(Self { mode, key })
    }

    pub async fn serve(self) -> io::Result<()> {
        match self.mode {
            Mode::Stream(addr) => tcp::serve(addr, self.key).await,
            Mode::Packet(addr) => udp::serve(addr, self.key).await,
            Mode::Both(addr) => {
                let tcp_task = awak::spawn(tcp::serve(Addr::Socket(addr), self.key.clone()));
                let udp_task = awak::spawn(udp::serve(addr, self.key));
                try_join(tcp_task, udp_task).await?;
                Ok(())
            }
        }
    }
}
