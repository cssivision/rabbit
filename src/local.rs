use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use awak::net::TcpStream;
use awak::time::timeout;
use awak::util::{IdleTimeout, copy_bidirectional_with_sizes};
use bytes::{Bytes, BytesMut};
use futures_util::AsyncWriteExt;
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HOST, HeaderName, HeaderValue};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rt::{HyperIo, HyperTimer};

use crate::CryptoStream;
use crate::cipher::Cipher;
use crate::config;
use crate::listener::{Listener, Stream};
use crate::util::{COPY_BUFFER_SIZE, generate_raw_addr, socks5_handshake, v5};
use crate::{DEFAULT_CHECK_INTERVAL, DEFAULT_IDLE_TIMEOUT};

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a freshly accepted connection may stay silent. Browsers send the
/// request as soon as they connect; this only bounds idle pre-connects.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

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
        log::info!(
            "listening for SOCKS5 and HTTP on {:?}",
            self.config.local_addr
        );
        loop {
            let socket = listener.accept().await?;
            let connection = ProxyConnection::new(self.config.server_addr, cipher.reset(), socket);
            awak::spawn(async move {
                if let Err(e) = connection.serve().await {
                    log::error!("failed to proxy; error={}", e);
                }
            })
            .detach();
        }
    }
}

struct ProxyConnection {
    server_addr: SocketAddr,
    cipher: Cipher,
    socket: Stream,
}

impl ProxyConnection {
    fn new(server_addr: SocketAddr, cipher: Cipher, socket: Stream) -> Self {
        Self {
            server_addr,
            cipher,
            socket,
        }
    }

    /// Dispatch one accepted connection to the SOCKS5 or HTTP front end.
    ///
    /// SOCKS5 starts with the version byte (0x05); every other connection is handed
    /// to hyper, whose parser decides whether the request is valid HTTP. Peeking
    /// leaves the first byte available to the selected handler.
    async fn serve(self) -> io::Result<()> {
        let mut first = [0u8; 1];
        let peeked = timeout(FIRST_BYTE_TIMEOUT, self.socket.peek(&mut first)).await??;
        if peeked == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before sending a request",
            ));
        }

        if first[0] == v5::VERSION {
            self.serve_socks5().await
        } else {
            self.serve_http().await
        }
    }

    async fn serve_socks5(mut self) -> io::Result<()> {
        let (host, port) = socks5_handshake(&mut self.socket, Duration::from_secs(3)).await?;
        log::debug!("proxy to address: {}:{}", host, port);

        let copy_chunk = self.cipher.max_payload_size();
        let mut upstream = connect_server(self.server_addr, self.cipher, &host, port).await?;

        let (n1, n2) = IdleTimeout::new(
            copy_bidirectional_with_sizes(&mut self.socket, &mut upstream, copy_chunk),
            DEFAULT_IDLE_TIMEOUT,
            DEFAULT_CHECK_INTERVAL,
        )
        .await??;
        log::debug!("proxy local => remote: {}, remote => local: {:?}", n1, n2);
        Ok(())
    }

    /// Serve an HTTP proxy connection.
    ///
    /// `http` owns the HTTP framing; this function decides what each request does:
    /// dial the rabbit server and either relay a `CONNECT` tunnel or forward a
    /// plain request over a hyper client connection.
    async fn serve_http(self) -> io::Result<()> {
        let proxy = HttpProxy {
            server_addr: self.server_addr,
            cipher: self.cipher,
        };
        let service = service_fn(|req| proxy.handle_request(req));

        http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .timer(HyperTimer::new())
            .serve_connection(HyperIo::new(self.socket), service)
            .with_upgrades()
            .await
            .map_err(io::Error::other)
    }
}

struct HttpProxy {
    server_addr: SocketAddr,
    cipher: Cipher,
}

impl HttpProxy {
    async fn handle_request(
        &self,
        req: Request<Incoming>,
    ) -> Result<Response<Either<Incoming, Full<Bytes>>>, hyper::Error> {
        let response = if req.method() == Method::CONNECT {
            self.handle_connect(req).await
        } else {
            self.handle_forward(req).await
        };
        Ok(response)
    }

    async fn handle_connect(
        &self,
        req: Request<Incoming>,
    ) -> Response<Either<Incoming, Full<Bytes>>> {
        let Some((host, port)) = connect_target(&req) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "CONNECT needs an authority-form target",
            );
        };
        let upstream =
            match connect_server(self.server_addr, self.cipher.reset(), &host, port).await {
                Ok(upstream) => upstream,
                Err(e) => return io_error_response(&e),
            };

        awak::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let mut client = HyperIo::new(upgraded);
                    let mut upstream = upstream;
                    let copy =
                        copy_bidirectional_with_sizes(&mut client, &mut upstream, COPY_BUFFER_SIZE);
                    if let Err(e) =
                        IdleTimeout::new(copy, DEFAULT_IDLE_TIMEOUT, DEFAULT_CHECK_INTERVAL).await
                    {
                        log::debug!("CONNECT tunnel closed: {}", e);
                    }
                }
                Err(e) => log::debug!("CONNECT upgrade failed: {}", e),
            }
        })
        .detach();

        empty_ok()
    }

    async fn handle_forward(
        &self,
        req: Request<Incoming>,
    ) -> Response<Either<Incoming, Full<Bytes>>> {
        let Some((host, port, outgoing)) = forward_request(req) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cannot determine the request target",
            );
        };
        let upstream =
            match connect_server(self.server_addr, self.cipher.reset(), &host, port).await {
                Ok(upstream) => upstream,
                Err(e) => return io_error_response(&e),
            };

        let (mut sender, connection) =
            match hyper::client::conn::http1::handshake(HyperIo::new(upstream)).await {
                Ok(pair) => pair,
                Err(e) => {
                    log::error!("failed to handshake with rabbit server: {}", e);
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "cannot reach the rabbit server",
                    );
                }
            };

        awak::spawn(async move {
            if let Err(e) = connection.await {
                log::debug!("upstream connection closed: {}", e);
            }
        })
        .detach();

        match sender.send_request(outgoing).await {
            Ok(response) => into_response(response),
            Err(e) => {
                log::debug!("upstream request to {}:{} failed: {}", host, port, e);
                error_response(StatusCode::BAD_GATEWAY, "upstream request failed")
            }
        }
    }
}

/// Open an encrypted connection to the rabbit server and announce `host:port`
/// as the final target.
pub(crate) async fn connect_server(
    server_addr: SocketAddr,
    cipher: Cipher,
    host: &str,
    port: u16,
) -> io::Result<CryptoStream<TcpStream>> {
    let is_aead2022 = cipher.is_aead2022();
    let socket = timeout(DEFAULT_CONNECT_TIMEOUT, TcpStream::connect(&server_addr)).await??;
    let _ = socket.set_nodelay(true);
    log::debug!("connected to server {}", server_addr);

    let mut socket = CryptoStream::local(cipher, socket);
    let mut rawaddr = generate_raw_addr(host, port);
    if is_aead2022 {
        let padding = BytesMut::zeroed(16);
        rawaddr.extend_from_slice(&u16::to_be_bytes(padding.len() as u16));
        rawaddr.extend_from_slice(&padding);
    }
    socket.write_all(&rawaddr).await?;
    socket.flush().await?;
    Ok(socket)
}

/// Target of a `CONNECT` request, defaulting to port 443.
pub(crate) fn connect_target(req: &Request<Incoming>) -> Option<(String, u16)> {
    let authority = req.uri().authority()?;
    Some((
        authority.host().to_owned(),
        authority.port_u16().unwrap_or(443),
    ))
}

/// Turn a plain proxy request into an origin-form request for `host:port`.
///
/// Returns the target and the rewritten request. Hop-by-hop and proxy headers
/// are dropped; the upstream is asked to close the connection afterwards.
pub(crate) fn forward_request(req: Request<Incoming>) -> Option<(String, u16, Request<Incoming>)> {
    let (host, port) = request_target(&req)?;
    let (parts, body) = req.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let mut outgoing = Request::new(body);
    *outgoing.method_mut() = parts.method;
    *outgoing.uri_mut() = path.parse().ok()?;
    *outgoing.version_mut() = hyper::Version::HTTP_11;
    let headers = outgoing.headers_mut();
    for (name, value) in parts.headers.iter() {
        if is_hop_by_hop(name) {
            continue;
        }
        headers.append(name, value.clone());
    }
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    if !headers.contains_key(HOST)
        && let Ok(value) = HeaderValue::from_str(&authority_string(&host, port))
    {
        headers.insert(HOST, value);
    }
    Some((host, port, outgoing))
}

/// Strip hop-by-hop headers from an upstream response.
pub(crate) fn into_response(
    response: Response<Incoming>,
) -> Response<Either<Incoming, Full<Bytes>>> {
    let (parts, body) = response.into_parts();
    let mut builder = Response::builder().status(parts.status);
    {
        let headers = builder.headers_mut().expect("response headers");
        for (name, value) in parts.headers.iter() {
            if is_hop_by_hop(name) {
                continue;
            }
            headers.append(name, value.clone());
        }
    }
    builder
        .body(Either::Left(body))
        .expect("response with an upstream body")
}

/// `200 OK` with an empty body, used to accept a `CONNECT` tunnel.
pub(crate) fn empty_ok() -> Response<Either<Incoming, Full<Bytes>>> {
    Response::new(Either::Right(Full::default()))
}

pub(crate) fn io_error_response(err: &io::Error) -> Response<Either<Incoming, Full<Bytes>>> {
    let status = match err.kind() {
        io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    error_response(
        status,
        status.canonical_reason().unwrap_or("upstream error"),
    )
}

pub(crate) fn error_response(
    status: StatusCode,
    message: &'static str,
) -> Response<Either<Incoming, Full<Bytes>>> {
    let body = Full::new(Bytes::from_static(message.as_bytes()));
    let mut response = Response::new(Either::Right(body));
    *response.status_mut() = status;
    response
}

/// Extract the origin `host:port` from an absolute-form request URI, falling
/// back to the `Host` header for clients that send origin-form requests.
fn request_target<B>(req: &Request<B>) -> Option<(String, u16)> {
    if let Some(authority) = req.uri().authority() {
        return Some((
            authority.host().to_owned(),
            authority.port_u16().unwrap_or(80),
        ));
    }
    let host = req.headers().get(HOST)?.to_str().ok()?;
    let authority: Authority = host.parse().ok()?;
    Some((
        authority.host().to_owned(),
        authority.port_u16().unwrap_or(80),
    ))
}

fn authority_string(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
