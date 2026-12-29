use std::io;
use std::time::Duration;

use awak::net::TcpStream;
use awak::util::IdleTimeout;
use bytes::Bytes;
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::header::{
    CONNECTION, CONTENT_LENGTH, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_rt::{HyperIo, HyperTimer};

use super::client::Dialer;
use super::{COPY_BUFFER_SIZE, tunnel};
use crate::addr::Address;
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn serve(socket: TcpStream, dialer: Dialer) -> io::Result<()> {
    let proxy = HttpProxy { dialer };
    let service = service_fn(|req| proxy.handle_request(req));

    let conn = http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(HyperTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(HyperIo::new(socket), service)
        .with_upgrades();

    IdleTimeout::new(conn, IDLE_TIMEOUT, CHECK_INTERVAL)
        .await?
        .map_err(io::Error::other)
}

struct HttpProxy {
    dialer: Dialer,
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
        let Some(target) = connect_target(&req) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "CONNECT needs an authority-form target",
            );
        };
        let upstream = match self.dialer.connect(&target).await {
            Ok(upstream) => upstream,
            Err(e) => return io_error_response(&e),
        };

        awak::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let mut client = HyperIo::new(upgraded);
                    let mut upstream = upstream;
                    if let Err(e) = tunnel(&mut client, &mut upstream, COPY_BUFFER_SIZE).await {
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
        let Some((target, outgoing)) = forward_request(req) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cannot determine the request target",
            );
        };
        let upstream = match self.dialer.connect(&target).await {
            Ok(upstream) => upstream,
            Err(e) => return io_error_response(&e),
        };

        let (mut sender, connection) = match hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .handshake(HyperIo::new(upstream))
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                log::error!("failed to handshake with rabbit server: {}", e);
                return error_response(StatusCode::BAD_GATEWAY, "cannot reach the rabbit server");
            }
        };

        awak::spawn(async move {
            match IdleTimeout::new(connection, IDLE_TIMEOUT, CHECK_INTERVAL).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => log::debug!("upstream connection closed: {}", e),
                Err(_) => log::debug!("upstream connection idle timed out"),
            }
        })
        .detach();

        match sender.send_request(outgoing).await {
            Ok(response) => into_response(response),
            Err(e) => {
                log::debug!("upstream request to {} failed: {}", target, e);
                error_response(StatusCode::BAD_GATEWAY, "upstream request failed")
            }
        }
    }
}

fn connect_target(req: &Request<Incoming>) -> Option<Address> {
    let authority = req.uri().authority()?;
    let host = trim_brackets(authority.host());
    let port = authority.port_u16().unwrap_or(443);
    Address::from_host_port(host, port).ok()
}

fn forward_request(req: Request<Incoming>) -> Option<(Address, Request<Incoming>)> {
    let (host, port) = request_target(&req)?;
    let target = Address::from_host_port(&host, port).ok()?;
    let (mut parts, body) = req.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    parts.uri = path.parse().ok()?;
    parts.version = hyper::Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers);
    parts
        .headers
        .insert(CONNECTION, HeaderValue::from_static("close"));
    if !parts.headers.contains_key(HOST)
        && let Ok(value) = HeaderValue::from_str(&authority_string(&host, port))
    {
        parts.headers.insert(HOST, value);
    }
    Some((target, Request::from_parts(parts, body)))
}

fn into_response(response: Response<Incoming>) -> Response<Either<Incoming, Full<Bytes>>> {
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(parts, Either::Left(body))
}

fn empty_ok() -> Response<Either<Incoming, Full<Bytes>>> {
    Response::new(Either::Right(Full::default()))
}

fn io_error_response(err: &io::Error) -> Response<Either<Incoming, Full<Bytes>>> {
    let status = match err.kind() {
        io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    error_response(
        status,
        status.canonical_reason().unwrap_or("upstream error"),
    )
}

fn error_response(
    status: StatusCode,
    message: &'static str,
) -> Response<Either<Incoming, Full<Bytes>>> {
    let body = Full::new(Bytes::from_static(message.as_bytes()));
    let mut response = Response::new(Either::Right(body));
    *response.status_mut() = status;
    response
}

fn request_target<B>(req: &Request<B>) -> Option<(String, u16)> {
    if let Some(authority) = req.uri().authority() {
        return Some((
            trim_brackets(authority.host()).to_owned(),
            authority.port_u16().unwrap_or(80),
        ));
    }
    let host = req.headers().get(HOST)?.to_str().ok()?;
    let authority: Authority = host.parse().ok()?;
    Some((
        trim_brackets(authority.host()).to_owned(),
        authority.port_u16().unwrap_or(80),
    ))
}

fn trim_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn authority_string(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let extra: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|t| HeaderName::from_bytes(t.trim_ascii()).ok())
        .filter(|name| name != "close" && name != HOST && name != CONTENT_LENGTH)
        .collect();

    for name in [
        CONNECTION,
        HeaderName::from_static("proxy-connection"),
        HeaderName::from_static("keep-alive"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    for name in extra {
        headers.remove(&name);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use awak::net::TcpListener;
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::cipher::{Key, Method as CipherMethod};

    #[test]
    fn strip_hop_by_hop_removes_static_and_connection_nominated_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            CONNECTION,
            HeaderValue::from_static("keep-alive, X-Custom-Hop, x-extra, Host, Content-Length"),
        );
        headers.append(CONNECTION, HeaderValue::from_static("X-Second-Hop"));
        headers.insert(HOST, HeaderValue::from_static("example.com"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("42"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        headers.insert("x-custom-hop", HeaderValue::from_static("drop-1"));
        headers.insert("x-extra", HeaderValue::from_static("drop-2"));
        headers.insert("x-second-hop", HeaderValue::from_static("drop-3"));
        headers.insert("x-end-to-end", HeaderValue::from_static("keep"));

        strip_hop_by_hop(&mut headers);

        assert!(!headers.contains_key(CONNECTION));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("proxy-connection"));
        assert!(!headers.contains_key("x-custom-hop"));
        assert!(!headers.contains_key("x-extra"));
        assert!(!headers.contains_key("x-second-hop"));
        assert_eq!(headers.get(HOST).unwrap(), "example.com");
        assert_eq!(headers.get(CONTENT_LENGTH).unwrap(), "42");
        assert_eq!(headers.get("x-end-to-end").unwrap(), "keep");
    }

    #[test]
    fn forward_preserves_header_case_and_strips_dynamic_hop_headers() {
        awak::block_on(async {
            let key = Key::new(CipherMethod::Aes128Gcm, "password").unwrap();

            let ss_listener =
                crate::net::bind_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let ss_addr = ss_listener.local_addr().unwrap();
            let ss_key = key.clone();
            let _ss_task = awak::spawn(async move {
                let (mut sock, _) = ss_listener.accept().await.unwrap();
                let mut stream =
                    crate::tcp::CryptoStream::server_with_filter(ss_key, &mut sock, None);
                let target = crate::tcp::read_target_header(&mut stream, false)
                    .await
                    .unwrap();
                let addr = target.resolve().await.unwrap();
                let mut up = TcpStream::connect(addr).await.unwrap();
                let _ = tunnel(&mut up, &mut stream, COPY_BUFFER_SIZE).await;
            });

            let origin = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let origin_task = awak::spawn(async move {
                let (mut sock, _) = origin.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req_str = String::from_utf8(raw).unwrap();
                assert!(
                    req_str.contains("X-Client-MixedCase: preserve-me\r\n"),
                    "{req_str}"
                );
                assert!(
                    !req_str.to_ascii_lowercase().contains("x-secret-hop:"),
                    "{req_str}"
                );

                sock.write_all(
                    b"HTTP/1.1 200 OK\r\n\
                      Connection: X-Upstream-Hop\r\n\
                      X-Upstream-Hop: strip-me\r\n\
                      X-Server-MixedCase: ok-value\r\n\
                      Content-Length: 2\r\n\r\nhi",
                )
                .await
                .unwrap();
            });

            let proxy_listener =
                crate::net::bind_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();
            let _proxy_task = awak::spawn(async move {
                let (sock, _) = proxy_listener.accept().await.unwrap();
                let _ = serve(
                    sock,
                    Dialer::with_connector(ss_addr, key, crate::net::Connector::direct()),
                )
                .await;
            });

            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "GET http://{origin_addr}/test HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Connection: close, X-Secret-Hop\r\n\
                 X-Secret-Hop: should-not-forward\r\n\
                 X-Client-MixedCase: preserve-me\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.contains("X-Server-MixedCase: ok-value\r\n"),
                "{resp_str}"
            );
            assert!(
                !resp_str.to_ascii_lowercase().contains("x-upstream-hop:"),
                "{resp_str}"
            );
            assert!(resp_str.ends_with("\r\n\r\nhi"), "{resp_str}");

            origin_task.await;
        });
    }
}
