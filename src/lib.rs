pub mod addr;
pub mod args;
pub mod cipher;
pub mod client;
pub mod config;
pub mod server;

mod net;
mod resolver;
mod tcp;
#[cfg_attr(not(test), allow(dead_code))]
mod tun;
mod udp;

use std::time::Duration;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const CHECK_INTERVAL: Duration = Duration::from_secs(3);
