use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use awak::net::TcpStream;
use awak::time::timeout;

use super::{CryptoStream, http, socks5, write_target_header};
use crate::addr::Address;
use crate::cipher::Key;
use crate::config::{self, Addr};
use crate::net::{Listener, Stream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct Dialer {
    server_addr: SocketAddr,
    key: Key,
}

impl Dialer {
    pub(crate) fn new(server_addr: SocketAddr, key: Key) -> Self {
        Self { server_addr, key }
    }

    pub(crate) fn max_payload_len(&self) -> usize {
        self.key.method().max_payload_len()
    }

    pub(crate) async fn connect(&self, target: &Address) -> io::Result<CryptoStream<TcpStream>> {
        let socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(self.server_addr)).await??;
        let _ = socket.set_nodelay(true);
        log::debug!("connected to server {}", self.server_addr);

        let mut stream = CryptoStream::client(self.key.clone(), socket);
        write_target_header(&mut stream, target, self.key.method().is_aead2022()).await?;
        Ok(stream)
    }
}

pub(crate) struct Client {
    local_addr: Addr,
    dialer: Dialer,
}

impl Client {
    pub(crate) fn from_config(cfg: &config::Client) -> io::Result<Self> {
        let key = Key::new(cfg.method, &cfg.password)?;
        Ok(Self {
            local_addr: cfg.local_addr.clone(),
            dialer: Dialer::new(cfg.server_addr, key),
        })
    }

    pub(crate) async fn listen(self) -> io::Result<()> {
        let listener = Listener::bind(&self.local_addr)?;
        log::info!("listening for SOCKS5 and HTTP on {:?}", self.local_addr);
        loop {
            let socket = listener.accept().await?;
            let dialer = self.dialer.clone();
            awak::spawn(async move {
                if let Err(e) = dispatch(socket, dialer).await {
                    log::error!("failed to proxy; error={}", e);
                }
            })
            .detach();
        }
    }
}

async fn dispatch(socket: Stream, dialer: Dialer) -> io::Result<()> {
    let mut first = [0u8; 1];
    let peeked = timeout(FIRST_BYTE_TIMEOUT, socket.peek(&mut first)).await??;
    if peeked == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before sending a request",
        ));
    }

    if first[0] == socks5::VERSION {
        socks5::serve(socket, dialer).await
    } else {
        http::serve(socket, dialer).await
    }
}
