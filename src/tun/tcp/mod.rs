mod phy;
mod stack;
mod stream;

use std::io;
use std::sync::Arc;
use std::task::Context;
use std::time::Instant;

use awak::Task;
use awak::time::timeout;
use futures_util::future::join_all;
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use self::stack::{Stack, SynVerdict};
use self::stream::TunStream;
use super::device::Device;
use super::packet::FlowKey;
use super::router::{Route, RoutePlan, Router};
use crate::consts;
use crate::net::Connector;
use crate::tcp;
use crate::tcp::client::Dialer;

enum AcceptTarget {
    Dns,
    Flow(RoutePlan),
}

/// TUN `:53` TCP DNS server answering RFC 1035 length-prefixed queries via `Router`
/// under a dedicated `TUN_MAX_INFLIGHT_DNS` concurrency budget.
struct DnsServer {
    router: Arc<Router>,
    tasks: Vec<Task<()>>,
}

impl DnsServer {
    fn new(router: Arc<Router>) -> Self {
        Self {
            router,
            tasks: Vec::new(),
        }
    }

    fn serve(&mut self, mut stream: TunStream) {
        if !self.can_spawn() {
            stream.abort();
            return;
        }
        let router = Arc::clone(&self.router);
        self.tasks.push(awak::spawn(async move {
            if let Err(e) = Self::serve_conn(stream, &router).await {
                log::debug!("TUN TCP DNS session ended: {e}");
            }
        }));
    }

    fn sweep(&mut self) {
        self.tasks.retain(|t| !t.is_finished());
    }

    async fn shutdown(&mut self) {
        let tasks = std::mem::take(&mut self.tasks);
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }

    fn can_spawn(&mut self) -> bool {
        if self.tasks.len() >= consts::TUN_MAX_INFLIGHT_DNS {
            self.sweep();
        }
        self.tasks.len() < consts::TUN_MAX_INFLIGHT_DNS
    }

    async fn serve_conn<S>(mut stream: S, router: &Router) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut len_buf = [0u8; 2];
        let mut query = Vec::new();
        while let Ok(res) = timeout(
            consts::TUN_DNS_IDLE_TIMEOUT,
            stream.read_exact(&mut len_buf),
        )
        .await
        {
            if let Err(e) = res {
                return if e.kind() == io::ErrorKind::UnexpectedEof {
                    Ok(())
                } else {
                    Err(e)
                };
            }
            let query_len = u16::from_be_bytes(len_buf) as usize;
            if query_len == 0 {
                return Ok(());
            }
            query.resize(query_len, 0);
            timeout(consts::TUN_DNS_READ_TIMEOUT, stream.read_exact(&mut query)).await??;
            let resp = match router.try_exchange_dns(&query) {
                Some(resp) => Some(resp),
                None => router.exchange_dns(&query).await,
            };
            if let Some(resp) = resp
                && let Ok(resp_len) = u16::try_from(resp.len())
            {
                stream.write_all(&resp_len.to_be_bytes()).await?;
                stream.write_all(&resp).await?;
                stream.flush().await?;
            }
        }
        Ok(())
    }
}

async fn serve_flow(
    mut client: TunStream,
    plan: RoutePlan,
    router: Arc<Router>,
    dialer: Option<Dialer>,
    connector: Connector,
) {
    let route = router.resolve(plan).await;

    let res: io::Result<()> = async {
        match route {
            Route::Reject | Route::Unresolved => {
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            }
            Route::Drop => {
                client.silent_drop();
                return Ok(());
            }
            Route::Proxy(target) => {
                let Some(dialer) = dialer.as_ref() else {
                    return Err(io::Error::from(io::ErrorKind::Unsupported));
                };
                let mut upstream = dialer.connect(&target.addr).await?;
                tcp::tunnel(&mut client, &mut upstream, dialer.max_payload_len()).await?;
            }
            Route::Direct { remote, .. } => {
                let mut upstream = timeout(
                    consts::TUN_DIRECT_CONNECT_TIMEOUT,
                    connector.connect_tcp(remote),
                )
                .await??;
                let _ = upstream.set_nodelay(true);
                tcp::tunnel(&mut client, &mut upstream, consts::COPY_BUF_SIZE).await?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = res {
        let flow = client.flow();
        log::debug!("TUN TCP flow {} -> {} aborted: {e}", flow.src, flow.dst);
        client.abort();
    }
}

struct SessionTable {
    router: Arc<Router>,
    dialer: Option<Dialer>,
    connector: Connector,
    tasks: Vec<Task<()>>,
}

impl SessionTable {
    fn new(router: Arc<Router>, dialer: Option<Dialer>, connector: Connector) -> Self {
        Self {
            router,
            dialer,
            connector,
            tasks: Vec::new(),
        }
    }

    fn plan(&self, flow: FlowKey) -> SynVerdict<AcceptTarget> {
        match self.router.plan_tcp(flow) {
            RoutePlan::Ready(Route::Drop) => SynVerdict::Drop,
            RoutePlan::Ready(Route::Reject) => SynVerdict::Reject,
            plan => SynVerdict::Accept {
                buf_size: consts::TUN_TCP_BUF_SIZE,
                data: AcceptTarget::Flow(plan),
            },
        }
    }

    fn spawn(&mut self, stream: TunStream, plan: RoutePlan) {
        if self.tasks.len() >= consts::TUN_TCP_MAX_SESSIONS {
            self.sweep();
        }
        let router = Arc::clone(&self.router);
        let dialer = self.dialer.clone();
        let connector = self.connector.clone();
        self.tasks.push(awak::spawn(serve_flow(
            stream, plan, router, dialer, connector,
        )));
    }

    fn sweep(&mut self) {
        self.tasks.retain(|t| !t.is_finished());
    }

    async fn shutdown(&mut self) {
        let tasks = std::mem::take(&mut self.tasks);
        join_all(tasks.into_iter().map(Task::cancel)).await;
    }
}

/// User-space TCP/ICMP relay coordinating `Stack` transport mechanics with `DnsServer` and `SessionTable`.
pub(super) struct Relay {
    stack: Stack<AcceptTarget>,
    dns: DnsServer,
    sessions: SessionTable,
}

impl Relay {
    pub(super) fn new(
        device: Arc<Device>,
        router: Arc<Router>,
        dialer: Option<Dialer>,
        connector: Connector,
    ) -> Self {
        let (tun_ipv4, tun_ipv6) = router.tun_addrs();
        let dns = DnsServer::new(Arc::clone(&router));
        let sessions = SessionTable::new(router, dialer, connector);
        Self {
            stack: Stack::new(device, tun_ipv4, tun_ipv6),
            dns,
            sessions,
        }
    }

    pub(super) fn flush_tx(&mut self, cx: &mut Context) -> io::Result<()> {
        let _ = self.stack.poll_flush_tx(cx)?;
        Ok(())
    }

    pub(super) fn ingest(&mut self, pkt: &[u8], syn: Option<FlowKey>, now: Instant) {
        let dns = &mut self.dns;
        let sessions = &self.sessions;
        self.stack.ingest(pkt, syn, now, |flow| {
            if flow.dst.port() == 53 {
                if dns.can_spawn() {
                    SynVerdict::Accept {
                        buf_size: consts::TUN_TCP_DNS_BUF_SIZE,
                        data: AcceptTarget::Dns,
                    }
                } else {
                    SynVerdict::Reject
                }
            } else {
                sessions.plan(flow)
            }
        });
    }

    pub(super) fn step(&mut self, cx: &mut Context) -> io::Result<()> {
        for (stream, target) in self.stack.poll_accept(cx)? {
            match target {
                AcceptTarget::Dns => self.dns.serve(stream),
                AcceptTarget::Flow(plan) => self.sessions.spawn(stream, plan),
            }
        }
        Ok(())
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        self.dns.sweep();
        self.sessions.sweep();
        self.stack.sweep(now);
    }

    pub(super) async fn shutdown(&mut self) {
        self.stack.shutdown();
        self.sessions.shutdown().await;
        self.dns.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use domain::base::iana::{Class, Rcode, Rtype};
    use domain::base::{Message, MessageBuilder, Name};

    use super::*;
    use crate::config;
    use crate::net::bind_tcp;

    fn build_query(id: u16, host: &str) -> Vec<u8> {
        let mut msg = MessageBuilder::new_vec();
        msg.header_mut().set_id(id);
        msg.header_mut().set_rd(true);
        let mut q = msg.question();
        q.push((
            Name::<Vec<u8>>::from_chars(host.chars()).unwrap(),
            Rtype::A,
            Class::IN,
        ))
        .unwrap();
        q.finish()
    }

    fn make_test_router() -> (Arc<Router>, std::path::PathBuf) {
        let snap =
            std::env::temp_dir().join(format!("rabbit_tcp_dns_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&snap);
        let cfg = config::Tun {
            fake_ip_snapshot: snap.clone(),
            dns_upstream: (Ipv4Addr::LOCALHOST, 9).into(),
            ..config::Tun::default()
        };
        let router = Router::new(&cfg, &[], Connector::direct(), false, false).unwrap();
        (Arc::new(router), snap)
    }

    #[test]
    fn serve_dns_pipelines_fake_ip_and_exits_on_zero_length_or_eof() {
        awak::block_on(async {
            let (router, snap) = make_test_router();

            // 1. Pipelined Fake-IP queries followed by zero-length sentinel exit cleanly.
            let listener = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_router = Arc::clone(&router);
            let srv = awak::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                DnsServer::serve_conn(stream, &srv_router).await.unwrap();
            });

            let mut cli = awak::net::TcpStream::connect(addr).await.unwrap();
            let q1 = build_query(0x1111, "one.tcp-dns.test");
            let q2 = build_query(0x2222, "two.tcp-dns.test");
            let mut batch = Vec::new();
            batch.extend_from_slice(&(q1.len() as u16).to_be_bytes());
            batch.extend_from_slice(&q1);
            batch.extend_from_slice(&(q2.len() as u16).to_be_bytes());
            batch.extend_from_slice(&q2);
            batch.extend_from_slice(&0u16.to_be_bytes());
            cli.write_all(&batch).await.unwrap();

            for expected_id in [0x1111u16, 0x2222u16] {
                let mut len_buf = [0u8; 2];
                cli.read_exact(&mut len_buf).await.unwrap();
                let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                cli.read_exact(&mut resp).await.unwrap();
                let msg = Message::from_octets(&resp).unwrap();
                assert_eq!(msg.header().id(), expected_id);
                assert_eq!(msg.header().rcode(), Rcode::NOERROR);
                assert_eq!(msg.header_counts().ancount(), 1);
            }
            srv.await;

            // 2. Clean EOF before reading length header returns Ok(()).
            let listener2 = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let addr2 = listener2.local_addr().unwrap();
            let srv2 = awak::spawn(async move {
                let (stream, _) = listener2.accept().await.unwrap();
                DnsServer::serve_conn(stream, &router).await.unwrap();
            });
            let cli2 = awak::net::TcpStream::connect(addr2).await.unwrap();
            drop(cli2);
            srv2.await;

            let _ = std::fs::remove_file(&snap);
        });
    }

    #[test]
    fn dns_server_enforces_max_inflight_cap_and_recovers_on_sweep() {
        awak::block_on(async {
            let (router, snap) = make_test_router();
            let mut dns = DnsServer::new(router);

            for _ in 0..(consts::TUN_MAX_INFLIGHT_DNS - 1) {
                dns.tasks.push(awak::spawn(std::future::pending::<()>()));
            }
            // Add one already-completed task so `can_spawn` at capacity reaps it lazily.
            let done = awak::spawn(async {});
            awak::time::delay_for(Duration::from_millis(5)).await;
            assert!(done.is_finished());
            dns.tasks.push(done);
            assert_eq!(dns.tasks.len(), consts::TUN_MAX_INFLIGHT_DNS);
            assert!(dns.can_spawn());
            assert_eq!(dns.tasks.len(), consts::TUN_MAX_INFLIGHT_DNS - 1);

            // Fill last slot with a pending task -> saturated `can_spawn` returns `false`.
            dns.tasks.push(awak::spawn(std::future::pending::<()>()));
            assert!(!dns.can_spawn());

            dns.shutdown().await;
            assert!(dns.can_spawn());
            let _ = std::fs::remove_file(&snap);
        });
    }
}
