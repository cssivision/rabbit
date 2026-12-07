use std::io;
use std::net::{SocketAddr, SocketAddrV4, TcpListener as PortReservation};
use std::pin::pin;
use std::time::Duration;

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;
use futures_util::future::{Either, select, try_join};
use futures_util::io::BufReader;
use futures_util::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt};
use rabbit::cipher::Method;
use rabbit::config::{Addr, Client, Server, Transport};
use rabbit::{listener::bind_tcp, local, server};
use rand::{Rng, SeedableRng, rngs::StdRng};

const LOOPBACK: &str = "127.0.0.1:0";
const PASSWORD: &str = "cCOgj5XnbkAoGKhaT/qBqA==";
const METHOD: Method = Method::Blake3Aes128Gcm;
const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_TIMEOUT: Duration = Duration::from_secs(20);
const BULK_BODY_SIZE: usize = 16 * 1024 * 1024 + 17;

#[derive(Debug)]
enum Frontend {
    Http,
    Socks5,
}

#[derive(Clone, Copy, Debug)]
enum Transfer {
    RequestResponse,
    FullDuplex,
}

#[test]
fn http_forwarding_through_local_and_server() {
    check_relay(
        Frontend::Http,
        Transfer::RequestResponse,
        b"ping",
        b"pong",
        SMOKE_TIMEOUT,
    );
}

#[test]
fn socks5_forwarding_through_local_and_server() {
    check_relay(
        Frontend::Socks5,
        Transfer::RequestResponse,
        b"ping",
        b"pong",
        SMOKE_TIMEOUT,
    );
}

#[test]
fn large_payloads_through_local_and_server() {
    check_bulk(Transfer::RequestResponse);
}

#[test]
fn simultaneous_bidirectional_payloads_through_local_and_server() {
    check_bulk(Transfer::FullDuplex);
}

fn check_bulk(transfer: Transfer) {
    let mut upload = vec![0; BULK_BODY_SIZE];
    let mut download = vec![0; BULK_BODY_SIZE];
    let mut rng = StdRng::seed_from_u64(42);
    rng.fill_bytes(&mut upload);
    rng.fill_bytes(&mut download);

    for frontend in [Frontend::Http, Frontend::Socks5] {
        check_relay(frontend, transfer, &upload, &download, BULK_TIMEOUT);
    }
}

fn check_relay(
    frontend: Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
    deadline: Duration,
) {
    let result = awak::block_on(timeout(
        deadline,
        run_relay(&frontend, transfer, upload, download),
    ));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{frontend:?} {transfer:?} relay failed: {err}"),
        Err(_) => panic!("{frontend:?} {transfer:?} relay timed out"),
    }
}

async fn run_relay(
    frontend: &Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let target = bind_tcp(LOOPBACK.parse().unwrap())?;
    let SocketAddr::V4(target_addr) = target.local_addr()? else {
        unreachable!("bound to IPv4 loopback");
    };

    let relay_port = PortReservation::bind(LOOPBACK)?;
    let local_port = PortReservation::bind(LOOPBACK)?;
    let relay_addr = relay_port.local_addr()?;
    let local_addr = local_port.local_addr()?;
    let relay = server::Service::new(Server {
        local_addr: Addr::Socket(relay_addr),
        password: PASSWORD.to_owned(),
        method: METHOD,
        transport: Transport::Stream,
    });
    let proxy = local::Service::new(Client {
        local_addr: Addr::Socket(local_addr),
        server_addr: relay_addr,
        password: PASSWORD.to_owned(),
        method: METHOD,
    });

    let relay = pin!(async {
        drop(relay_port);
        relay.serve().await
    });
    let proxy = pin!(async {
        drop(local_port);
        proxy.serve().await
    });
    let services = select(relay, proxy);
    let round_trip = async {
        match transfer {
            Transfer::RequestResponse => {
                try_join(
                    serve_target(target, upload, download),
                    send_request(local_addr, target_addr, frontend, upload, download),
                )
                .await
            }
            Transfer::FullDuplex => {
                let serve_tunnel = async {
                    let (socket, _) = target.accept().await?;
                    exchange_duplex(BufReader::new(socket), download, upload).await
                };
                let use_tunnel = async {
                    let socket = connect_tunnel(local_addr, target_addr, frontend).await?;
                    exchange_duplex(socket, upload, download).await
                };
                try_join(serve_tunnel, use_tunnel).await
            }
        }
    };

    // Both service futures bind their sockets on their first poll.
    match select(services, pin!(round_trip)).await {
        Either::Left((Either::Left((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("server stopped before the round trip")))
        }
        Either::Left((Either::Right((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("local stopped before the round trip")))
        }
        Either::Right((result, _)) => result.map(|((), ())| ()),
    }
}

async fn check_headers(reader: &mut BufReader<TcpStream>, expected_start: &str) -> io::Result<()> {
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    assert_eq!(line, expected_start);
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await?, 0, "incomplete headers");
        if line == "\r\n" {
            break;
        }
    }
    Ok(())
}

async fn check_payload(reader: &mut (impl AsyncRead + Unpin), body: &[u8]) -> io::Result<()> {
    let mut buf = [0; 16 * 1024];
    for (i, expected) in body.chunks(buf.len()).enumerate() {
        let actual = &mut buf[..expected.len()];
        reader.read_exact(actual).await?;
        assert!(actual == expected, "body differs in chunk {i}");
    }
    Ok(())
}

async fn serve_target(listener: TcpListener, upload: &[u8], download: &[u8]) -> io::Result<()> {
    let (socket, _) = listener.accept().await?;
    let mut reader = BufReader::new(socket);
    check_headers(&mut reader, "POST /echo HTTP/1.1\r\n").await?;
    check_payload(&mut reader, upload).await?;
    let mut socket = reader.into_inner();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        download.len()
    );
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(download).await
}

async fn send_request(
    local_addr: SocketAddr,
    target_addr: SocketAddrV4,
    frontend: &Frontend,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let mut client = TcpStream::connect(local_addr).await?;
    let path = match frontend {
        Frontend::Http => format!("http://{target_addr}/echo"),
        Frontend::Socks5 => {
            socks5_connect(&mut client, target_addr).await?;
            "/echo".to_owned()
        }
    };
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: {target_addr}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        upload.len()
    );
    client.write_all(headers.as_bytes()).await?;
    client.write_all(upload).await?;

    let mut reader = BufReader::new(client);
    check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
    check_payload(&mut reader, download).await?;
    assert_eq!(reader.read(&mut [0]).await?, 0, "unexpected response data");
    Ok(())
}

async fn connect_tunnel(
    local_addr: SocketAddr,
    target_addr: SocketAddrV4,
    frontend: &Frontend,
) -> io::Result<BufReader<TcpStream>> {
    let mut socket = TcpStream::connect(local_addr).await?;
    match frontend {
        Frontend::Http => {
            let request = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
            socket.write_all(request.as_bytes()).await?;
            let mut reader = BufReader::new(socket);
            check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
            Ok(reader)
        }
        Frontend::Socks5 => {
            socks5_connect(&mut socket, target_addr).await?;
            Ok(BufReader::new(socket))
        }
    }
}

async fn exchange_duplex(
    socket: BufReader<TcpStream>,
    outgoing: &[u8],
    incoming: &[u8],
) -> io::Result<()> {
    let (mut reader, mut writer) = socket.split();
    let (out_first, out_rest) = outgoing.split_at(outgoing.len() / 2);
    let (in_first, in_rest) = incoming.split_at(incoming.len() / 2);

    // Neither endpoint sends its second half until it receives the peer's first half.
    try_join(
        writer.write_all(out_first),
        check_payload(&mut reader, in_first),
    )
    .await?;

    try_join(
        async {
            writer.write_all(out_rest).await?;
            writer.close().await
        },
        async {
            check_payload(&mut reader, in_rest).await?;
            assert_eq!(reader.read(&mut [0]).await?, 0, "unexpected tunnel data");
            Ok(())
        },
    )
    .await?;
    Ok(())
}

async fn socks5_connect(client: &mut TcpStream, target_addr: SocketAddrV4) -> io::Result<()> {
    client.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);

    let mut request = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
    request[4..8].copy_from_slice(&target_addr.ip().octets());
    request[8..].copy_from_slice(&target_addr.port().to_be_bytes());
    client.write_all(&request).await?;
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await?;
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    Ok(())
}
