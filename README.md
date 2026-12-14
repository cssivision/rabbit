# rabbit

[![Build](https://github.com/cssivision/rabbit/workflows/build/badge.svg)](
https://github.com/cssivision/rabbit/actions)
[![License](http://img.shields.io/badge/license-mit-blue.svg)](https://github.com/cssivision/rabbit/blob/master/LICENSE)

personal tunnel in rust.

# Configuration
config.toml
```toml
[[server]]
local_addr = "127.0.0.1:9006"
password = "password"
method = "aes-128-cfb"
```

## UDP

Both `[[server]]` and `[[client]]` accept `mode = "tcp_only"` (TCP streams,
the default), `"udp_only"` (UDP datagrams), or `"tcp_and_udp"` (TCP and UDP on
the same socket address):

```toml
[[server]]
local_addr = "127.0.0.1:19030"
password = "AAAAAAAAAAAAAAAAAAAAAA=="
method = "2022-blake3-aes-128-gcm"
mode = "tcp_and_udp"

[[client]]
local_addr = "127.0.0.1:1080"
server_addr = "127.0.0.1:19030"
password = "AAAAAAAAAAAAAAAAAAAAAA=="
method = "2022-blake3-aes-128-gcm"
mode = "tcp_and_udp"
```

On clients with `mode = "tcp_and_udp"`, the local SOCKS5 listener handles RFC
1928 `UDP ASSOCIATE` (`0x03`) alongside `CONNECT` (`0x01`), advertising
`local_addr` by default (or `udp_associate_addr = "0.0.0.0:2080"` when external
NAT / port-forwarding remaps the UDP port). `mode = "udp_only"` runs the
SOCKS5 UDP datagram relay standalone.

The UDP wire format follows the shadowsocks specification:

* legacy AEAD / stream ciphers: `salt | SOCKS5 address | payload | tag`, a fresh
  salt per datagram in both directions (SIP004).
* `2022-*` ciphers: SIP022, i.e. an encrypted separate header carrying the
  session id and packet id, a per-session subkey and a replay window
  (`2022-blake3-chacha20-poly1305` puts the nonce in front instead).

The server side has been tested against other shadowsocks implementations for
all three 2022 methods over UDP.

## SOCKS5 and HTTP on one local port

Each `[[client]]` listener speaks both SOCKS5 and HTTP. The protocol is picked
from the first byte: `0x05` starts a SOCKS5 handshake; every other connection
is handed to the HTTP proxy parser.

Plain `http://` requests are forwarded straight to the rabbit server over the
encrypted stream, which dials the origin. `CONNECT` requests become opaque
tunnels, so HTTPS works unchanged.

One upstream connection is opened per plain HTTP request and the request is
sent with `Connection: close`; a client-side connection may still carry
requests for several origins. A `CONNECT` tunnel always opens a fresh
encrypted connection.

```toml
[[client]]
local_addr = "127.0.0.1:1080"
server_addr = "example.com:8388"
password = "password"
method = "aes-128-gcm"
```

```sh
curl -x http://127.0.0.1:1080 http://example.com/
curl -x http://127.0.0.1:1080 https://example.com/   # CONNECT tunnel
curl --socks5-hostname 127.0.0.1:1080 http://example.com/
```

# Supported ciphers

| Family | Methods |
| --- | --- |
| AEAD 2022 (SIP022) | `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` |
| AEAD (SIP004) | `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-poly1305`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305` |
| Stream | `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`, `camellia-128-cfb`, `camellia-192-cfb`, `camellia-256-cfb`, `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `chacha20`, `chacha20-ietf`, `salsa20` |

`2022-*` methods take the base64 encoded pre-shared key as the `password`
(16 bytes for `aes-128-gcm`, 32 bytes otherwise), and are supported for both
TCP and UDP.

# Usage

`rabbit` is a single binary: it starts every component present in the config
file and runs until interrupted.

```sh
RUST_LOG=info ./rabbit -c config.toml
```

# Licenses

All source code is licensed under the [MIT License](https://github.com/cssivision/rabbit/blob/master/LICENSE).
