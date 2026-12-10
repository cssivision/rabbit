use std::io;

use crate::{config, tcp};

pub struct Client {
    inner: tcp::Client,
}

impl Client {
    pub fn new(cfg: &config::Client) -> io::Result<Self> {
        Ok(Self {
            inner: tcp::Client::from_config(cfg)?,
        })
    }

    pub async fn listen(self) -> io::Result<()> {
        self.inner.listen().await
    }
}
