use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use awak::net::TcpStream;
use awak::time::timeout;
use awak::util::{IdleTimeout, copy_bidirectional_with_sizes};
use bytes::BytesMut;
use futures_util::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::CipherStream;
use crate::cipher::Cipher;
use crate::config;
use crate::listener::Listener;
use crate::socks5;
use crate::util::generate_raw_addr;
use crate::{DEFAULT_CHECK_INTERVAL, DEFAULT_IDLE_TIMEOUT};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

pub struct Server {
    services: Vec<Service>,
}

impl Server {
    pub fn new(configs: Vec<config::Client>) -> Server {
        let services = configs.into_iter().map(Service::new).collect();
        Server { services }
    }

    pub fn serve(self) {
        for s in self.services {
            awak::spawn(async move {
                if let Err(e) = s.serve().await {
                    log::error!("server fail: {:?}", e);
                }
            })
            .detach();
        }
    }
}

pub struct Service {
    config: config::Client,
}

impl Service {
    pub fn new(config: config::Client) -> Service {
        Service { config }
    }

    pub async fn serve(&self) -> io::Result<()> {
        let cipher = Cipher::new(self.config.method, &self.config.password)?;
        let local_addr = self.config.local_addr.clone();
        let listener = Listener::bind(local_addr).await?;
        log::info!("listening connections on {:?}", self.config.local_addr);
        loop {
            let mut socket = listener.accept().await?;
            let cipher = cipher.reset();
            let server_addr = self.config.server_addr;
            let proxy = async move {
                if let Err(e) = proxy(server_addr, cipher, &mut socket).await {
                    log::error!("failed to proxy; error={}", e);
                }
            };
            awak::spawn(proxy).detach();
        }
    }
}

async fn proxy<A>(
    server_addr: SocketAddr,
    cipher: Cipher,
    socket1: &mut A,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let (host, port) = socks5::handshake(socket1, Duration::from_secs(3)).await?;
    log::debug!("proxy to address: {}:{}", host, port);

    let mut socket2 = timeout(DEFAULT_CONNECT_TIMEOUT, TcpStream::connect(&server_addr)).await??;
    let _ = socket2.set_nodelay(true);
    log::debug!("connected to server {}", server_addr);

    let is_aead2022 = cipher.is_aead2022();
    let copy_chunk = cipher.max_payload_size();
    let mut socket2 = CipherStream::local(cipher, &mut socket2);

    let mut rawaddr = generate_raw_addr(&host, port);
    if is_aead2022 {
        let padding = BytesMut::zeroed(16);
        rawaddr.extend_from_slice(&u16::to_be_bytes(padding.len() as u16));
        rawaddr.extend_from_slice(&padding);
    }
    socket2.write_all(&rawaddr).await?;

    let (n1, n2) = IdleTimeout::new(
        copy_bidirectional_with_sizes(socket1, &mut socket2, copy_chunk),
        DEFAULT_IDLE_TIMEOUT,
        DEFAULT_CHECK_INTERVAL,
    )
    .await??;
    log::debug!("proxy local => remote: {}, remote => local: {:?}", n1, n2);
    Ok((n1, n2))
}
