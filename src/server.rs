use std::io;

use futures_util::future::try_join;

use crate::config::{self, Transport};
use crate::{tcp, udp};

pub struct Server {
    tcp: Option<tcp::Forwarder>,
    udp: Option<udp::Forwarder>,
}

impl Server {
    pub fn new(cfg: &config::Server) -> io::Result<Self> {
        let (tcp, udp) = match cfg.transport {
            Transport::Stream => (Some(tcp::Forwarder::from_config(cfg)?), None),
            Transport::Packet => (None, Some(udp::Forwarder::from_config(cfg)?)),
            Transport::Both => (
                Some(tcp::Forwarder::from_config(cfg)?),
                Some(udp::Forwarder::from_config(cfg)?),
            ),
        };
        Ok(Self { tcp, udp })
    }

    pub async fn serve(self) -> io::Result<()> {
        match (self.tcp, self.udp) {
            (Some(tcp), Some(udp)) => {
                let tcp_task = awak::spawn(tcp.serve());
                let udp_task = awak::spawn(udp.serve());
                try_join(tcp_task, udp_task).await?;
                Ok(())
            }
            (Some(tcp), None) => tcp.serve().await,
            (None, Some(udp)) => udp.serve().await,
            (None, None) => Ok(()),
        }
    }
}
