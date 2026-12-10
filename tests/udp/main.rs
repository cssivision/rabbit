#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::SocketAddrV4;
use std::pin::pin;
use std::time::Duration;

use awak::net::{TcpStream, UdpSocket};
use awak::time::timeout;
use futures_util::future::{Either, select, try_join};
use rabbit::addr::Address;
use rabbit::cipher::{Key, Method};
use rabbit::client::Client;
use rabbit::config::{self, Addr, Transport};
use rabbit::server::Server;
use rabbit::udp::legacy;
use rabbit::udp::sip022::Sip022;

use support::{
    LOOPBACK, UdpEcho, bind_tcp_listener, password_for, reserve_both, reserve_tcp, reserve_udp,
    send_http_request, serve_http_echo,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn udp_loopback_across_all_cipher_families() {
    let echo = UdpEcho::start().unwrap();
    let methods = [
        Method::Aes128Cfb,
        Method::ChaCha20Ietf,
        Method::Aes128Gcm,
        Method::ChaCha20IetfPoly1305,
        Method::Blake3Aes128Gcm,
        Method::Blake3Aes256Gcm,
        Method::Blake3ChaCha20Poly1305,
    ];

    for method in methods {
        awak::block_on(async {
            timeout(TEST_TIMEOUT, run_udp_round_trip(method, echo.addr))
                .await
                .unwrap_or_else(|_| panic!("{method:?} UDP test timed out"))
                .unwrap_or_else(|e| panic!("{method:?} UDP test failed: {e}"));
        });
    }
}

#[test]
fn udp_sessions_keep_isolated_upstream_sockets_and_reject_replays() {
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    awak::block_on(async {
        timeout(TEST_TIMEOUT, async {
            let port = reserve_udp()?;
            let server_addr = port.local_addr()?;
            let password = password_for(Method::Blake3Aes128Gcm);
            let key = Key::new(Method::Blake3Aes128Gcm, password)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.to_owned(),
                method: Method::Blake3Aes128Gcm,
                transport: Transport::Packet,
            })?;

            let serve_fut = pin!(async {
                drop(port);
                server.serve().await
            });

            let check_fut = async {
                let sock_a = bind_connected_client(server_addr).await?;
                let sock_b = bind_connected_client(server_addr).await?;
                let mut codec_a = Sip022::new(key.method(), key.as_bytes())?;
                let mut codec_b = Sip022::new(key.method(), key.as_bytes())?;

                // Distinct client sessions must receive distinct upstream UDP ports.
                let pkt_a1 = codec_a.seal_client(0x1001, 1, &target, b"what-port")?;
                let pkt_b1 = codec_b.seal_client(0x2002, 1, &target, b"what-port")?;
                sock_a.send(&pkt_a1).await?;
                sock_b.send(&pkt_b1).await?;

                let mut buf = vec![0u8; 2048];
                let na = sock_a.recv(&mut buf).await?;
                let rep_a = codec_a.open_server(&buf[..na])?;
                let nb = sock_b.recv(&mut buf).await?;
                let rep_b = codec_b.open_server(&buf[..nb])?;

                assert_eq!(rep_a.client_session_id, 0x1001);
                assert_eq!(rep_b.client_session_id, 0x2002);
                assert_eq!(rep_a.payload.len(), 2);
                assert_eq!(rep_b.payload.len(), 2);
                assert_ne!(
                    rep_a.payload, rep_b.payload,
                    "distinct sessions shared the same upstream UDP port"
                );

                // Replaying packet_id = 1 must be dropped without producing a reply.
                sock_a.send(&pkt_a1).await?;
                assert!(
                    timeout(Duration::from_millis(150), sock_a.recv(&mut buf))
                        .await
                        .is_err(),
                    "replayed SIP022 datagram produced an unexpected reply"
                );

                // Next packet_id = 2 on the same session must still succeed.
                let pkt_a2 = codec_a.seal_client(0x1001, 2, &target, b"after-replay")?;
                sock_a.send(&pkt_a2).await?;
                let n2 = sock_a.recv(&mut buf).await?;
                let rep_a2 = codec_a.open_server(&buf[..n2])?;
                assert_eq!(&rep_a2.payload[..], b"after-replay");
                assert_eq!(rep_a2.packet_id, 2);
                Ok::<(), io::Error>(())
            };

            match select(serve_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => {
                    res.and_then(|()| Err(io::Error::other("server stopped early")))
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
    });
}

#[test]
fn both_transport_serves_tcp_and_udp_together() {
    let echo = UdpEcho::start().unwrap();
    let udp_target = Address::Socket(echo.addr);

    awak::block_on(async {
        timeout(TEST_TIMEOUT, async {
            let (tcp_target, tcp_target_addr): (_, SocketAddrV4) = bind_tcp_listener()?;
            let (res_tcp, res_udp, server_addr) = reserve_both()?;
            let client_port = reserve_tcp()?;
            let client_addr = client_port.local_addr()?;

            let method = Method::Blake3Aes256Gcm;
            let password = password_for(method).to_owned();
            let key = Key::new(method, &password)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.clone(),
                method,
                transport: Transport::Both,
            })?;
            let client = Client::new(&config::Client {
                local_addr: Addr::Socket(client_addr),
                server_addr,
                password,
                method,
            })?;

            let serve_fut = pin!(async {
                drop((res_tcp, res_udp));
                server.serve().await
            });
            let client_fut = pin!(async {
                drop(client_port);
                client.listen().await
            });
            let services = select(serve_fut, client_fut);

            let check_fut = async {
                let udp_sock = bind_connected_client(server_addr).await?;
                let mut sip = Sip022::new(key.method(), key.as_bytes())?;
                let pkt = sip.seal_client(0x99, 1, &udp_target, b"both-udp")?;
                udp_sock.send(&pkt).await?;

                let mut buf = vec![0u8; 1024];
                let n = udp_sock.recv(&mut buf).await?;
                let rep = sip.open_server(&buf[..n])?;
                assert_eq!(&rep.payload[..], b"both-udp");

                let dial_tcp = async {
                    let sock = TcpStream::connect(client_addr).await?;
                    send_http_request(sock, tcp_target_addr, true, b"both-tcp", b"tcp-ok").await
                };
                try_join(
                    serve_http_echo(tcp_target, b"both-tcp", b"tcp-ok"),
                    dial_tcp,
                )
                .await?;
                Ok::<(), io::Error>(())
            };

            match select(services, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left(_) => Err(io::Error::other("service exited early")),
            }
        })
        .await
        .unwrap()
        .unwrap();
    });
}

async fn run_udp_round_trip(method: Method, echo_addr: std::net::SocketAddr) -> io::Result<()> {
    let port = reserve_udp()?;
    let server_addr = port.local_addr()?;
    let password = password_for(method);
    let key = Key::new(method, password)?;
    let target = Address::Socket(echo_addr);

    let server = Server::new(&config::Server {
        local_addr: Addr::Socket(server_addr),
        password: password.to_owned(),
        method,
        transport: Transport::Packet,
    })?;

    let serve_fut = pin!(async {
        drop(port);
        server.serve().await
    });

    let check_fut = async {
        let sock = bind_connected_client(server_addr).await?;
        let mut sip = Sip022::from_key(&key)?;
        let mut recv_buf = vec![0u8; 65_536];

        for (idx, size) in [0usize, 1, 1400, 16_384, 32_000].into_iter().enumerate() {
            let payload: Vec<u8> = (0..size).map(|i| ((i + idx) % 251) as u8).collect();
            let wire = match &mut sip {
                Some(codec) => codec.seal_client(0x7777, idx as u64 + 1, &target, &payload)?,
                None => legacy::seal(&key, &target, &payload)?,
            };

            sock.send(&wire).await?;
            let n = sock.recv(&mut recv_buf).await?;
            let decoded = match &mut sip {
                Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
                None => legacy::open(&key, &recv_buf[..n])?.1,
            };
            assert_eq!(&decoded[..], &payload[..]);
        }

        // Also test Domain("127.0.0.1", port) target path through UDP relay.
        let domain_target = Address::Domain("127.0.0.1".to_owned(), echo_addr.port());
        let wire = match &mut sip {
            Some(codec) => codec.seal_client(0x7777, 100, &domain_target, b"domain-echo")?,
            None => legacy::seal(&key, &domain_target, b"domain-echo")?,
        };
        sock.send(&wire).await?;
        let n = sock.recv(&mut recv_buf).await?;
        let decoded = match &mut sip {
            Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
            None => legacy::open(&key, &recv_buf[..n])?.1,
        };
        assert_eq!(&decoded[..], b"domain-echo");

        Ok::<(), io::Error>(())
    };

    match select(serve_fut, pin!(check_fut)).await {
        Either::Right((res, _)) => res,
        Either::Left((res, _)) => res.and_then(|()| Err(io::Error::other("server stopped early"))),
    }
}

async fn bind_connected_client(server_addr: std::net::SocketAddr) -> io::Result<UdpSocket> {
    // Yield once so the pinned server future binds its UDP socket first.
    awak::time::delay_for(Duration::from_millis(5)).await;
    let sock = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
    sock.connect(server_addr)?;
    Ok(sock)
}

use std::net::SocketAddr;
