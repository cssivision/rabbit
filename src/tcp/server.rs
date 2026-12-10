use std::io;
use std::time::Duration;

use awak::net::TcpStream;
use awak::time::timeout;
use futures_util::{AsyncRead, AsyncWrite};

use super::{CryptoStream, read_target_header, relay};
use crate::cipher::Key;
use crate::config::{self, Addr};
use crate::net::Listener;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct Forwarder {
    local_addr: Addr,
    key: Key,
}

impl Forwarder {
    pub(crate) fn from_config(cfg: &config::Server) -> io::Result<Self> {
        let key = Key::new(cfg.method, &cfg.password)?;
        Ok(Self {
            local_addr: cfg.local_addr.clone(),
            key,
        })
    }

    pub(crate) async fn serve(self) -> io::Result<()> {
        let listener = Listener::bind(&self.local_addr)?;
        log::info!("listening on {:?}", self.local_addr);
        loop {
            let mut socket = listener.accept().await?;
            let key = self.key.clone();
            awak::spawn(async move {
                if let Err(e) = dispatch(key, &mut socket).await {
                    log::error!("failed to proxy; error={}", e);
                }
            })
            .detach();
        }
    }
}

async fn dispatch<S>(key: Key, client: &mut S) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let method = key.method();
    let max_payload = method.max_payload_len();
    let mut stream = CryptoStream::server(key, client);

    let target = read_target_header(&mut stream, method.is_aead2022()).await?;
    log::debug!("proxy to address: {}", target);

    let addr = timeout(RESOLVE_TIMEOUT, target.resolve())
        .await
        .map_err(|e| io::Error::other(format!("resolve timeout: {e:?}")))?
        .map_err(|e| io::Error::other(format!("resolve fail: {e:?}")))?;
    log::debug!("resolved target {} -> {}", target, addr);

    let mut upstream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|e| io::Error::other(format!("connect timeout: {e:?}")))?
        .map_err(|e| io::Error::other(format!("connect fail: {e:?}")))?;
    let _ = upstream.set_nodelay(true);
    log::debug!("connected to {}", addr);

    relay(&mut upstream, &mut stream, max_payload).await
}
