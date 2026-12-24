use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;

use super::{CryptoStream, SaltFilter, is_transient_accept_error, read_target_header, tunnel};
use crate::cipher::Key;
use crate::net::bind_tcp;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) async fn serve(local_addr: SocketAddr, key: Key) -> io::Result<()> {
    let listener = bind_tcp(local_addr)?;
    log::info!("listening on {local_addr}");
    Relay::new(listener, key).run().await
}

struct Relay {
    listener: TcpListener,
    key: Key,
    salt_filter: Option<Arc<SaltFilter>>,
}

impl Relay {
    fn new(listener: TcpListener, key: Key) -> Self {
        let salt_filter = key
            .method()
            .is_aead2022()
            .then(|| Arc::new(SaltFilter::new(Instant::now())));
        Self {
            listener,
            key,
            salt_filter,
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
            let key = self.key.clone();
            let salt_filter = self.salt_filter.clone();
            awak::spawn(async move {
                if let Err(e) = Self::tunnel(key, socket, salt_filter).await {
                    log::error!("failed to proxy; error={e}");
                }
            })
            .detach();
        }
    }

    async fn tunnel(
        key: Key,
        mut client: TcpStream,
        salt_filter: Option<Arc<SaltFilter>>,
    ) -> io::Result<(u64, u64)> {
        let method = key.method();
        let max_payload = method.max_payload_len();
        let mut stream = CryptoStream::server_with_filter(key, &mut client, salt_filter);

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
