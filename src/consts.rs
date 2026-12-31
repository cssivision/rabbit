use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use cfg_if::cfg_if;
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

// ---------------------------------------------------------------------------
// Global timers & sockets
// ---------------------------------------------------------------------------

pub(crate) const CHECK_INTERVAL: Duration = Duration::from_secs(3);
pub(crate) const RECV_BUF_SIZE: usize = 65_536;
pub(crate) const NOFILE_TARGETS: &[u64] = &[1_048_576, 65_536, 10_240, 4_096, 2_048, 1_024];

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const SOCKET_BUF_SIZE: usize = 256 * 1024;
    } else {
        pub(crate) const SOCKET_BUF_SIZE: usize = 4 * 1024 * 1024;
    }
}

// ---------------------------------------------------------------------------
// SOCKS5, HTTP proxy & local DNS resolver
// ---------------------------------------------------------------------------

pub(crate) const ATYP_IPV4: u8 = 1;
pub(crate) const ATYP_DOMAIN: u8 = 3;
pub(crate) const ATYP_IPV6: u8 = 4;

pub(crate) const SOCKS5_VERSION: u8 = 5;
pub(crate) const SOCKS5_AUTH_NONE: u8 = 0;
pub(crate) const SOCKS5_CMD_CONNECT: u8 = 1;
pub(crate) const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 3;
pub(crate) const SOCKS5_REPLY_SUCCESS: u8 = 0;
pub(crate) const SOCKS5_REPLY_CMD_NOT_SUPPORTED: u8 = 7;
pub(crate) const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// Cipher & TCP relay
// ---------------------------------------------------------------------------

pub(crate) const MD5_LEN: usize = 16;
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const AEAD_SUBKEY_INFO: &[u8] = b"ss-subkey";
pub(crate) const AEAD2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

pub(crate) const AEAD2022_MAX_TIME_DIFF_SECS: u64 = 30;
pub(crate) const AEAD2022_SALT_ROTATE_INTERVAL: Duration =
    Duration::from_secs(2 * AEAD2022_MAX_TIME_DIFF_SECS);
pub(crate) const AEAD2022_INITIAL_PADDING_LEN: usize = 16;
pub(crate) const AEAD2022_MAX_PADDING_LEN: usize = 900;

pub(crate) const STREAM_INITIAL_BUF_CAP: usize = 4096;
pub(crate) const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub(crate) const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const TCP_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const TCP_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const COPY_BUF_SIZE: usize = 16 * 1024;
    } else {
        pub(crate) const COPY_BUF_SIZE: usize = 64 * 1024;
    }
}

// ---------------------------------------------------------------------------
// UDP relay & SIP022
// ---------------------------------------------------------------------------

pub(crate) const MAX_UDP_PAYLOAD_LEN: usize = 65_507;
pub(crate) const MAX_BATCH_PACKETS: usize = 64;
pub(crate) const MAX_PENDING_PACKETS: usize = 64;
pub(crate) const MAX_SESSION_RESOLVED_HOSTS: usize = 256;

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const MAX_UDP_SESSIONS: usize = 256;
        pub(crate) const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
    } else {
        pub(crate) const MAX_UDP_SESSIONS: usize = 1024;
        pub(crate) const UDP_IDLE_TIMEOUT: Duration = TCP_IDLE_TIMEOUT;
    }
}

pub(crate) const SIP022_AES_HEADER_LEN: usize = 16;
pub(crate) const SIP022_CHACHA_NONCE_LEN: usize = 24;
pub(crate) const SIP022_BLOCK_BIT_LOG: u32 = 6;
pub(crate) const SIP022_RING_BLOCKS: u64 = 128;
pub(crate) const SIP022_WINDOW_SIZE: u64 = (SIP022_RING_BLOCKS - 1) * (1 << SIP022_BLOCK_BIT_LOG);
pub(crate) const SIP022_BLOCK_MASK: u64 = SIP022_RING_BLOCKS - 1;
pub(crate) const SIP022_BIT_MASK: u64 = (1 << SIP022_BLOCK_BIT_LOG) - 1;

// ---------------------------------------------------------------------------
// TUN stack (device, TCP, UDP)
// ---------------------------------------------------------------------------

pub(crate) const MIN_IPV6_MTU: u16 = 1280;
pub(crate) const DEFAULT_TUN_MTU: u16 = 1400;
pub(crate) const DEFAULT_HOP_LIMIT: u8 = 64;
pub(crate) const FAKE_IP_FLUSH_TICKS: u32 = 20;

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const DEFAULT_TUN_WORKERS: usize = 2;
        pub(crate) const TUN_TCP_BUF_SIZE: usize = 32 * 1024;
        pub(crate) const TUN_MAX_TCP_SESSIONS: usize = 256;
        pub(crate) const TUN_MAX_RX_PACKETS: usize = 128;
        pub(crate) const TUN_MAX_TX_PACKETS: usize = 128;
    } else {
        pub(crate) const DEFAULT_TUN_WORKERS: usize = 4;
        pub(crate) const TUN_TCP_BUF_SIZE: usize = 256 * 1024;
        pub(crate) const TUN_MAX_TCP_SESSIONS: usize = 1024;
        pub(crate) const TUN_MAX_RX_PACKETS: usize = 512;
        pub(crate) const TUN_MAX_TX_PACKETS: usize = 512;
    }
}

pub(crate) const TUN_TCP_DNS_BUF_SIZE: usize = 8 * 1024;
pub(crate) const TUN_MAX_TX_QUEUE: usize = TUN_MAX_TX_PACKETS + TUN_MAX_RX_PACKETS;
pub(crate) const TUN_MAX_POOLED_PACKETS: usize = 256;
pub(crate) const TUN_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const TUN_DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const TUN_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const TUN_DNS_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const TUN_TCP_KEEPALIVE: SmolDuration = SmolDuration::from_secs(28);
pub(crate) const TUN_TCP_TIMEOUT: SmolDuration = SmolDuration::from_secs(75);

pub(crate) const MAX_FAKE_REMOTES_PER_SESSION: usize = 64;
pub(crate) const FAKE_REMOTE_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const MAX_RESOLVING_FLOWS: usize = 64;
        pub(crate) const MAX_INFLIGHT_DNS: usize = 64;
    } else {
        pub(crate) const MAX_RESOLVING_FLOWS: usize = 256;
        pub(crate) const MAX_INFLIGHT_DNS: usize = 256;
    }
}

// ---------------------------------------------------------------------------
// Fake-IP, DNS & routing rules
// ---------------------------------------------------------------------------

cfg_if! {
    if #[cfg(target_os = "ios")] {
        pub(crate) const MAX_FAKE_IP_ENTRIES: usize = 4_096;
    } else {
        pub(crate) const MAX_FAKE_IP_ENTRIES: usize = 65_536;
    }
}

pub(crate) const DNS_FAKE_IP_TTL_SECS: u32 = 1;
pub(crate) const DNS_LOCAL_TTL_SECS: u32 = 60;
pub(crate) const TUN_UDP_ROUTE_TTL: Duration = Duration::from_secs(DNS_LOCAL_TTL_SECS as u64);
pub(crate) const EDNS_UDP_PAYLOAD_LEN: u16 = 1232;
pub(crate) const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) const DEFAULT_ALWAYS_REAL_IP: &[&str] = &[
    "time.*.com",
    "time*.apple.com",
    "time.*.apple.com",
    "ntp.*.com",
    "+.pool.ntp.org",
    "captive.apple.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "+.push.apple.com",
    "localhost.ptlogin2.qq.com",
];

pub(crate) const RESERVED_IPV4_CIDRS: &[Ipv4Cidr] = &[
    Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 3),
];

pub(crate) const RESERVED_IPV6_CIDRS: &[Ipv6Cidr] = &[
    Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 128),
    Ipv6Cidr::new(Ipv6Addr::LOCALHOST, 128),
    Ipv6Cidr::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    Ipv6Cidr::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    Ipv6Cidr::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

pub(crate) const MAX_RULE_COMPOUND_DEPTH: usize = 16;
