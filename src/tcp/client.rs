use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;

use super::{CryptoStream, MAX_BATCH_ACCEPTS, http, poll_accept, socks5, write_target_header};
use crate::addr::Address;
use crate::cipher::Key;
use crate::net::bind_tcp;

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
    Relay::new(listener, server_addr, key, udp_addr).await
}

#[derive(Clone)]
pub(super) struct Dialer {
    server_addr: SocketAddr,
    key: Key,
}

impl Dialer {
    pub(super) fn new(server_addr: SocketAddr, key: Key) -> Self {
        Self { server_addr, key }
    }

    pub(super) fn max_payload_len(&self) -> usize {
        self.key.method().max_payload_len()
    }

    pub(super) async fn connect(&self, target: &Address) -> io::Result<CryptoStream<TcpStream>> {
        let socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(self.server_addr)).await??;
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
    fn new(
        listener: TcpListener,
        server_addr: SocketAddr,
        key: Key,
        udp_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            listener,
            dialer: Dialer::new(server_addr, key),
            udp_addr,
        }
    }

    fn poll_accept(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut budget = MAX_BATCH_ACCEPTS;
        while budget > 0 {
            let (socket, peer) = match poll_accept(&self.listener, cx)? {
                Poll::Ready(v) => v,
                Poll::Pending => return Ok(false),
            };
            budget -= 1;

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
        Ok(true)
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

impl Future for Relay {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.poll_accept(cx)? {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}
