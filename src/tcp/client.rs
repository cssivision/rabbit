use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;

use super::{CryptoStream, http, is_transient_accept_error, socks5, write_target_header};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::{Connector, bind_tcp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn serve(
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    key: Key,
    udp_addr: Option<SocketAddr>,
) -> io::Result<()> {
    let listener = bind_tcp(local_addr)?;
    log::info!("listening for SOCKS5 and HTTP on {local_addr}");
    Relay::new(listener, Dialer::new(server_addr, key), udp_addr)
        .run()
        .await
}

#[derive(Clone)]
pub(crate) struct Dialer {
    server_addr: SocketAddr,
    key: Key,
    connector: Connector,
}

impl Dialer {
    pub(crate) fn new(server_addr: SocketAddr, key: Key) -> Self {
        Self::with_connector(server_addr, key, Connector::direct())
    }

    #[allow(dead_code)] // Used by `src/tun/stack.rs` in Module 4.
    pub(crate) fn with_connector(server_addr: SocketAddr, key: Key, connector: Connector) -> Self {
        Self {
            server_addr,
            key,
            connector,
        }
    }

    pub(crate) fn max_payload_len(&self) -> usize {
        self.key.method().max_payload_len()
    }

    pub(crate) async fn connect(&self, target: &Address) -> io::Result<CryptoStream<TcpStream>> {
        let socket = timeout(
            CONNECT_TIMEOUT,
            self.connector.connect_tcp(self.server_addr),
        )
        .await??;
        let _ = socket.set_nodelay(true);
        log::debug!("connected to server {}", self.server_addr);

        let mut stream = CryptoStream::client(self.key.clone(), socket);
        write_target_header(&mut stream, target, self.key.method().is_aead2022()).await?;
        Ok(stream)
    }
}

struct Relay {
    listener: TcpListener,
    dialer: Dialer,
    udp_addr: Option<SocketAddr>,
}

impl Relay {
    fn new(listener: TcpListener, dialer: Dialer, udp_addr: Option<SocketAddr>) -> Self {
        Self {
            listener,
            dialer,
            udp_addr,
        }
    }

    async fn run(self) -> io::Result<()> {
        loop {
            let (socket, peer) = match self.listener.accept().await {
                Ok(v) => v,
                Err(e) if is_transient_accept_error(&e) => {
                    log::debug!("accept tcp transient error: {e}");
                    continue;
                }
                Err(e) => return Err(e),
            };
            let _ = socket.set_nodelay(true);

            log::debug!("accept tcp from {peer}");
            let dialer = self.dialer.clone();
            let udp_addr = self.udp_addr;
            awak::spawn(async move {
                if let Err(e) = Self::tunnel(socket, dialer, udp_addr).await {
                    log::error!("failed to proxy; error={e}");
                }
            })
            .detach();
        }
    }

    async fn tunnel(
        socket: TcpStream,
        dialer: Dialer,
        udp_addr: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mut first = [0u8; 1];
        let peeked = timeout(FIRST_BYTE_TIMEOUT, socket.peek(&mut first)).await??;
        if peeked == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before sending a request",
            ));
        }

        if first[0] == socks5::VERSION {
            socks5::serve(socket, dialer, udp_addr).await
        } else {
            http::serve(socket, dialer).await
        }
    }
}
