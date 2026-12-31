use std::env;
use std::io;
use std::path::PathBuf;
use std::pin::pin;

use awak::signal::unix::{SignalKind, Signals};
use futures_util::future::{Either, select, try_join_all};
use getopts::Options;
use rabbit::client::Client;
use rabbit::config::Config;
use rabbit::server::Server;

fn parse_config_path(name: &str) -> io::Result<Option<PathBuf>> {
    let args: Vec<String> = env::args().collect();

    let mut opts = Options::new();
    opts.optopt("c", "", "configuration path", "PATH");
    opts.optflag("h", "help", "print this help");

    let usage = || opts.usage(&format!("Usage: {name} -c PATH"));
    let matches = opts.parse(&args[1..]).map_err(|e| {
        eprint!("{}", usage());
        io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
    })?;

    if matches.opt_present("h") {
        print!("{}", usage());
        return Ok(None);
    }

    let Some(path) = matches.opt_str("c").filter(|s| !s.is_empty()) else {
        eprint!("{}", usage());
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing required -c PATH option",
        ));
    };

    Ok(Some(PathBuf::from(path)))
}

fn main() -> io::Result<()> {
    env_logger::init();

    let Some(config_path) = parse_config_path("rabbit")? else {
        return Ok(());
    };
    let cfg = Config::from_file(&config_path)?;

    let client_cfgs = cfg.client.unwrap_or_default();
    let server_cfgs = cfg.server.unwrap_or_default();
    if client_cfgs.is_empty() && server_cfgs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration contains neither [[client]] nor [[server]]",
        ));
    }

    for c in &client_cfgs {
        log::info!(
            "configured client {} -> {} ({:?}, {:?})",
            c.local_addr,
            c.server_addr,
            c.method,
            c.mode
        );
    }
    for s in &server_cfgs {
        log::info!(
            "configured server {} ({:?}, {:?})",
            s.local_addr,
            s.method,
            s.mode
        );
    }

    let clients: Vec<Client> = client_cfgs
        .iter()
        .map(Client::new)
        .collect::<io::Result<_>>()?;
    let servers: Vec<Server> = server_cfgs
        .iter()
        .map(Server::new)
        .collect::<io::Result<_>>()?;

    awak::block_on(async move {
        let mut signals = Signals::new([SignalKind::interrupt(), SignalKind::terminate()])?;

        let mut tasks = Vec::with_capacity(clients.len() + servers.len());
        for client in clients {
            tasks.push(awak::spawn(client.serve()));
        }
        for server in servers {
            tasks.push(awak::spawn(server.serve()));
        }

        let services = pin!(try_join_all(tasks));
        let shutdown = pin!(signals.recv());
        match select(services, shutdown).await {
            Either::Left((res, _)) => {
                res?;
                Ok(())
            }
            Either::Right((kind, _)) => {
                if let Some(kind) = kind {
                    log::info!("received {kind:?}, shutting down");
                }
                Ok(())
            }
        }
    })
}
