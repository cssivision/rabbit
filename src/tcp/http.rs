use std::io;

use awak::net::TcpStream;
use bytes::Bytes;
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HOST, HeaderName, HeaderValue};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rt::{HyperIo, HyperTimer};

use super::client::Dialer;
use super::{COPY_BUFFER_SIZE, tunnel};
use crate::addr::Address;

pub(super) async fn serve(socket: TcpStream, dialer: Dialer) -> io::Result<()> {
    let proxy = HttpProxy { dialer };
    let service = service_fn(|req| proxy.handle_request(req));

    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(HyperTimer::new())
        .serve_connection(HyperIo::new(socket), service)
        .with_upgrades()
        .await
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
    Some((target, outgoing))
}

fn into_response(response: Response<Incoming>) -> Response<Either<Incoming, Full<Bytes>>> {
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
