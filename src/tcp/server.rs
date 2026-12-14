use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;

use super::{CryptoStream, MAX_BATCH_ACCEPTS, poll_accept, read_target_header, tunnel};
use crate::cipher::Key;
use crate::net::bind_tcp;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let listener = bind_tcp(local_addr)?;
    log::info!("listening on {local_addr}");
    Relay::new(listener, key).await
}

struct Relay {
    listener: TcpListener,
    key: Key,
}

impl Relay {
    fn new(listener: TcpListener, key: Key) -> Self {
        Self { listener, key }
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
            let key = self.key.clone();
            awak::spawn(async move {
                if let Err(e) = Self::tunnel(key, socket).await {
                    log::error!("failed to proxy; error={e}");
                }
            })
            .detach();
        }
        Ok(true)
    }

    async fn tunnel(key: Key, mut client: TcpStream) -> io::Result<(u64, u64)> {
        let method = key.method();
        let max_payload = method.max_payload_len();
        let mut stream = CryptoStream::server(key, &mut client);

        let target = read_target_header(&mut stream, method.is_aead2022()).await?;
        log::debug!("proxy to address: {target}");

        let addr = target.resolve().await?;
        log::debug!("resolved target {target} -> {addr}");

        let mut upstream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|e| io::Error::other(format!("connect timeout: {e:?}")))?
            .map_err(|e| io::Error::other(format!("connect fail: {e:?}")))?;
        let _ = upstream.set_nodelay(true);
        log::debug!("connected to {addr}");

        tunnel(&mut upstream, &mut stream, max_payload).await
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
