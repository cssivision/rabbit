#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::pin;
use std::time::Duration;

use awak::net::{TcpStream, UnixStream};
use awak::time::timeout;
use futures_util::future::{Either, select, try_join};
use futures_util::io::BufReader;
use futures_util::{AsyncReadExt, AsyncWriteExt};
use rabbit::cipher::Method;
use rabbit::client::Client;
use rabbit::config::{self, Addr, Transport};
use rabbit::server::Server;
use rand::{Rng, SeedableRng, rngs::StdRng};

use support::{
    TempUnixPath, bind_tcp_listener, check_headers, check_payload, password_for, reserve_tcp,
    send_http_request, serve_http_echo, socks5_connect,
};

const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_TIMEOUT: Duration = Duration::from_secs(20);
const BULK_BODY_SIZE: usize = 16 * 1024 * 1024 + 17;

#[derive(Clone, Copy, Debug)]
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
fn http_and_socks5_across_cipher_families() {
    let methods = [
        Method::Aes128Cfb,
        Method::ChaCha20Ietf,
        Method::Aes128Gcm,
        Method::ChaCha20IetfPoly1305,
        Method::XChaCha20IetfPoly1305,
        Method::Blake3Aes128Gcm,
        Method::Blake3Aes256Gcm,
        Method::Blake3ChaCha20Poly1305,
    ];

    for method in methods {
        for frontend in [Frontend::Http, Frontend::Socks5] {
            check_relay(
                method,
                frontend,
                Transfer::RequestResponse,
                b"ping",
                b"pong",
                SMOKE_TIMEOUT,
            );
        }
    }
}

#[test]
fn large_payloads_through_client_and_server() {
    check_bulk(Transfer::RequestResponse);
}

#[test]
fn simultaneous_bidirectional_payloads_through_client_and_server() {
    check_bulk(Transfer::FullDuplex);
}

#[test]
fn unix_domain_socket_listener_relays_traffic() {
    let sock_client = TempUnixPath::new("client");
    let sock_server = TempUnixPath::new("server");

    awak::block_on(async {
        timeout(SMOKE_TIMEOUT, async {
            let (target, target_addr) = bind_tcp_listener()?;
            let server_port = reserve_tcp()?;
            let server_addr = server_port.local_addr()?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password_for(Method::Blake3Aes128Gcm).to_owned(),
                method: Method::Blake3Aes128Gcm,
                transport: Transport::Stream,
            })?;
            let client = Client::new(&config::Client {
                local_addr: Addr::Path(sock_client.path().to_path_buf()),
                server_addr,
                password: password_for(Method::Blake3Aes128Gcm).to_owned(),
                method: Method::Blake3Aes128Gcm,
            })?;

            // Also verify Server::new accepts Unix stream path and rejects UDP on Unix path.
            assert!(
                Server::new(&config::Server {
                    local_addr: Addr::Path(sock_server.path().to_path_buf()),
                    password: "password".to_owned(),
                    method: Method::Aes128Gcm,
                    transport: Transport::Stream,
                })
                .is_ok()
            );
            assert!(
                Server::new(&config::Server {
                    local_addr: Addr::Path(sock_server.path().to_path_buf()),
                    password: "password".to_owned(),
                    method: Method::Aes128Gcm,
                    transport: Transport::Packet,
                })
                .is_err()
            );

            drop(server_port);
            let server_fut = pin!(server.serve());
            let client_fut = pin!(client.listen());
            let services = select(server_fut, client_fut);

            let round_trip = async {
                // Give listener tasks one poll before dialing the Unix socket.
                let echo_fut = serve_http_echo(target, b"unix-ping", b"unix-pong");
                let dial_fut = async {
                    let mut stream = loop {
                        match UnixStream::connect(sock_client.path()).await {
                            Ok(s) => break s,
                            Err(_) => awak::time::delay_for(Duration::from_millis(10)).await,
                        }
                    };
                    socks5_connect(&mut stream, target_addr).await?;
                    let req = format!(
                        "POST /echo HTTP/1.1\r\nHost: {target_addr}\r\n\
                         Content-Length: 9\r\nConnection: close\r\n\r\nunix-ping"
                    );
                    stream.write_all(req.as_bytes()).await?;
                    let mut reader = BufReader::new(stream);
                    check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
                    check_payload(&mut reader, b"unix-pong").await
                };
                try_join(echo_fut, dial_fut).await
            };

            match select(services, pin!(round_trip)).await {
                Either::Right((res, _)) => res.map(|((), ())| ()),
                Either::Left(_) => Err(io::Error::other("service exited unexpectedly")),
            }
        })
        .await?
    })
    .unwrap();
}

#[test]
fn invalid_aead2022_psk_fails_synchronously_in_new() {
    let bad_client = config::Client {
        local_addr: Addr::Socket("127.0.0.1:0".parse().unwrap()),
        server_addr: "127.0.0.1:9000".parse().unwrap(),
        password: "not-a-valid-16b-psk".to_owned(),
        method: Method::Blake3Aes128Gcm,
    };
    assert!(Client::new(&bad_client).is_err());

    let bad_server = config::Server {
        local_addr: Addr::Socket("127.0.0.1:0".parse().unwrap()),
        password: "short".to_owned(),
        method: Method::Blake3Aes256Gcm,
        transport: Transport::Stream,
    };
    assert!(Server::new(&bad_server).is_err());
}

fn check_bulk(transfer: Transfer) {
    let mut upload = vec![0; BULK_BODY_SIZE];
    let mut download = vec![0; BULK_BODY_SIZE];
    let mut rng = StdRng::seed_from_u64(42);
    rng.fill_bytes(&mut upload);
    rng.fill_bytes(&mut download);

    for frontend in [Frontend::Http, Frontend::Socks5] {
        check_relay(
            Method::Blake3Aes128Gcm,
            frontend,
            transfer,
            &upload,
            &download,
            BULK_TIMEOUT,
        );
    }
}

fn check_relay(
    method: Method,
    frontend: Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
    deadline: Duration,
) {
    let result = awak::block_on(timeout(
        deadline,
        run_relay(method, frontend, transfer, upload, download),
    ));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{method:?} {frontend:?} {transfer:?} relay failed: {err}"),
        Err(_) => panic!("{method:?} {frontend:?} {transfer:?} relay timed out"),
    }
}

async fn run_relay(
    method: Method,
    frontend: Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let (target, target_addr) = bind_tcp_listener()?;
    let relay_port = reserve_tcp()?;
    let local_port = reserve_tcp()?;
    let relay_addr = relay_port.local_addr()?;
    let local_addr = local_port.local_addr()?;
    let password = password_for(method).to_owned();

    let server = Server::new(&config::Server {
        local_addr: Addr::Socket(relay_addr),
        password: password.clone(),
        method,
        transport: Transport::Stream,
    })?;
    let client = Client::new(&config::Client {
        local_addr: Addr::Socket(local_addr),
        server_addr: relay_addr,
        password,
        method,
    })?;

    let relay = pin!(async {
        drop(relay_port);
        server.serve().await
    });
    let proxy = pin!(async {
        drop(local_port);
        client.listen().await
    });
    let services = select(relay, proxy);

    let round_trip = async {
        match transfer {
            Transfer::RequestResponse => {
                let dial = async {
                    let socket = TcpStream::connect(local_addr).await?;
                    send_http_request(
                        socket,
                        target_addr,
                        matches!(frontend, Frontend::Socks5),
                        upload,
                        download,
                    )
                    .await
                };
                try_join(serve_http_echo(target, upload, download), dial).await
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

    match select(services, pin!(round_trip)).await {
        Either::Left((Either::Left((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("server stopped before round trip")))
        }
        Either::Left((Either::Right((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("client stopped before round trip")))
        }
        Either::Right((result, _)) => result.map(|((), ())| ()),
    }
}

async fn connect_tunnel(
    local_addr: SocketAddr,
    target_addr: SocketAddrV4,
    frontend: Frontend,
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
