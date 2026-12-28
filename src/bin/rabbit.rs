use std::io;

use awak::signal::unix::{SignalKind, Signals};
use rabbit::args::parse_args;
use rabbit::{client::Client, server::Server};

fn main() -> io::Result<()> {
    env_logger::init();

    awak::block_on(async {
        let cfg = parse_args("rabbit")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid configuration"))?;
        log::info!(
            "config: \n{}",
            toml::ser::to_string_pretty(&cfg).map_err(io::Error::other)?
        );

        let clients: Vec<Client> = cfg
            .client
            .unwrap_or_default()
            .iter()
            .map(Client::new)
            .collect::<io::Result<_>>()?;

        let servers: Vec<Server> = cfg
            .server
            .unwrap_or_default()
            .iter()
            .map(Server::new)
            .collect::<io::Result<_>>()?;

        let mut signals = Signals::new([SignalKind::interrupt(), SignalKind::terminate()])?;

        for client in clients {
            awak::spawn(async move {
                if let Err(err) = client.serve().await {
                    log::error!("client fail: {:?}", err);
                }
            })
            .detach();
        }

        for server in servers {
            awak::spawn(async move {
                if let Err(err) = server.serve().await {
                    log::error!("server fail: {:?}", err);
                }
            })
            .detach();
        }

        if let Some(kind) = signals.recv().await {
            log::info!("received {kind:?}, shutting down");
        }
        Ok(())
    })
}
