use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use futures_util::{AsyncRead, AsyncWrite};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy;
use smoltcp::socket::tcp::{self, SocketBuffer};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

use super::super::packet::{FlowKey, to_smol_ip};
use crate::consts;

fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    match ep.addr {
        IpAddress::Ipv4(v4) => SocketAddr::from((v4, ep.port)),
        IpAddress::Ipv6(v6) => SocketAddr::from((v6, ep.port)),
    }
}

struct TableInner {
    sockets: SocketSet<'static>,
    closing: Vec<(SocketHandle, FlowKey)>,
    active_flows: HashSet<FlowKey>,
    waker: Option<Waker>,
    dirty: bool,
    closed: bool,
}

impl TableInner {
    fn new() -> Self {
        Self {
            sockets: SocketSet::new(Vec::new()),
            closing: Vec::new(),
            active_flows: HashSet::new(),
            waker: None,
            dirty: false,
            closed: false,
        }
    }

    fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let handles: Vec<SocketHandle> = self.sockets.iter().map(|(h, _)| h).collect();
        for handle in handles {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        self.sockets = SocketSet::new(Vec::new());
        self.closing.clear();
        self.active_flows.clear();
        self.waker = None;
        self.dirty = false;
    }

    fn register_waker(&mut self, waker: &Waker) {
        if !self.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.waker = Some(waker.clone());
        }
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn can_accept(&mut self, flow: FlowKey) -> bool {
        if self.closed {
            return false;
        }
        self.reap_closed();
        !self.active_flows.contains(&flow) && self.active_flows.len() < consts::TUN_TCP_MAX_SESSIONS
    }

    fn insert(&mut self, flow: FlowKey, sock: tcp::Socket<'static>) -> Option<SocketHandle> {
        if self.closed
            || self.active_flows.contains(&flow)
            || self.active_flows.len() >= consts::TUN_TCP_MAX_SESSIONS
        {
            return None;
        }
        self.active_flows.insert(flow);
        Some(self.sockets.add(sock))
    }

    fn state(&self, handle: SocketHandle) -> tcp::State {
        self.sockets.get::<tcp::Socket>(handle).state()
    }

    fn remote_addr(&self, handle: SocketHandle) -> Option<SocketAddr> {
        self.sockets
            .get::<tcp::Socket>(handle)
            .remote_endpoint()
            .map(from_smol_endpoint)
    }

    fn remove(&mut self, handle: SocketHandle, flow: FlowKey) {
        if self.closed {
            return;
        }
        self.sockets.remove(handle);
        self.active_flows.remove(&flow);
    }

    fn abort(&mut self, handle: SocketHandle, flow: FlowKey) {
        if self.closed {
            return;
        }
        self.sockets.get_mut::<tcp::Socket>(handle).abort();
        self.closing.push((handle, flow));
        self.mark_dirty();
    }

    fn close_write(&mut self, handle: SocketHandle) {
        if self.closed {
            return;
        }
        self.sockets.get_mut::<tcp::Socket>(handle).close();
        self.mark_dirty();
    }

    fn release_stream(&mut self, handle: SocketHandle, flow: FlowKey, write_closed: bool) {
        if self.closed {
            return;
        }
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        if !write_closed {
            sock.close();
        }
        if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
            self.sockets.remove(handle);
            self.active_flows.remove(&flow);
        } else {
            self.closing.push((handle, flow));
            self.mark_dirty();
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut Context,
        handle: SocketHandle,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        if sock.can_recv() {
            let n = sock.recv_slice(buf).unwrap_or(0);
            self.mark_dirty();
            return Poll::Ready(Ok(n));
        }
        if !sock.may_recv() {
            return match sock.recv_slice(&mut []) {
                Ok(_) | Err(tcp::RecvError::Finished) => Poll::Ready(Ok(0)),
                Err(tcp::RecvError::InvalidState) => {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
                }
            };
        }
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }

    fn poll_write(
        &mut self,
        cx: &mut Context,
        handle: SocketHandle,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        if sock.can_send() {
            let n = sock
                .send_slice(buf)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            self.mark_dirty();
            return Poll::Ready(Ok(n));
        }
        if !sock.may_send() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        sock.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn reap_closed(&mut self) {
        let Self {
            sockets,
            closing,
            active_flows,
            ..
        } = self;
        closing.retain(|&(handle, flow)| {
            let sock = sockets.get::<tcp::Socket>(handle);
            if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                sockets.remove(handle);
                active_flows.remove(&flow);
                false
            } else {
                true
            }
        });
    }
}

/// Thread-safe handle to the shared `smoltcp` socket table mediating between `Stack` and `TunStream`.
#[derive(Clone)]
pub(super) struct SocketTable(Arc<Mutex<TableInner>>);

impl SocketTable {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(TableInner::new())))
    }

    pub(super) fn can_accept(&self, flow: FlowKey) -> bool {
        self.0.lock().unwrap().can_accept(flow)
    }

    pub(super) fn listen(&self, flow: FlowKey, buf_size: usize) -> Option<SocketHandle> {
        let mut sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; buf_size]),
            SocketBuffer::new(vec![0u8; buf_size]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(consts::TUN_TCP_KEEPALIVE));
        sock.set_timeout(Some(consts::TUN_TCP_TIMEOUT));

        let listen_ep = IpListenEndpoint {
            addr: Some(to_smol_ip(flow.dst.ip())),
            port: flow.dst.port(),
        };
        sock.listen(listen_ep).ok()?;
        self.0.lock().unwrap().insert(flow, sock)
    }

    pub(super) fn lock_step(&self, waker: &Waker, has_work: bool) -> Option<TableGuard<'_>> {
        let mut inner = self.0.lock().unwrap();
        inner.register_waker(waker);
        if !has_work && !inner.dirty {
            return None;
        }
        Some(TableGuard { inner, table: self })
    }

    pub(super) fn abort_many(&self, expired: &[(SocketHandle, FlowKey)]) {
        if expired.is_empty() {
            return;
        }
        let mut inner = self.0.lock().unwrap();
        for &(handle, flow) in expired {
            inner.abort(handle, flow);
        }
    }

    pub(super) fn shutdown(&self) {
        self.0.lock().unwrap().shutdown();
    }
}

/// Single-acquisition lock guard driving a batched `Interface::poll` and handshake settlement pass.
pub(super) struct TableGuard<'a> {
    inner: MutexGuard<'a, TableInner>,
    table: &'a SocketTable,
}

impl TableGuard<'_> {
    pub(super) fn poll_iface<D: phy::Device>(
        &mut self,
        iface: &mut Interface,
        now: SmolInstant,
        dev: &mut D,
    ) {
        self.inner.dirty = false;
        let _ = iface.poll(now, dev, &mut self.inner.sockets);
    }

    pub(super) fn state(&self, handle: SocketHandle) -> tcp::State {
        self.inner.state(handle)
    }

    pub(super) fn remote_addr(&self, handle: SocketHandle) -> Option<SocketAddr> {
        self.inner.remote_addr(handle)
    }

    pub(super) fn accept_stream(&self, handle: SocketHandle, flow: FlowKey) -> TunStream {
        TunStream {
            handle: Some(handle),
            write_closed: false,
            flow,
            table: self.table.clone(),
        }
    }

    pub(super) fn remove(&mut self, handle: SocketHandle, flow: FlowKey) {
        self.inner.remove(handle, flow);
    }

    pub(super) fn reap_closed(&mut self) {
        self.inner.reap_closed();
    }

    pub(super) fn next_delay(
        &self,
        iface: &mut Interface,
        now: SmolInstant,
    ) -> Option<SmolDuration> {
        iface.poll_delay(now, &self.inner.sockets)
    }
}

/// Async TCP byte stream backed by a `smoltcp` socket ring buffer.
pub(super) struct TunStream {
    handle: Option<SocketHandle>,
    write_closed: bool,
    flow: FlowKey,
    table: SocketTable,
}

impl TunStream {
    pub(super) fn flow(&self) -> FlowKey {
        self.flow
    }

    pub(super) fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table.0.lock().unwrap().abort(handle, self.flow);
        }
    }

    pub(super) fn silent_drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table.0.lock().unwrap().remove(handle, self.flow);
        }
    }
}

impl Drop for TunStream {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.table
                .0
                .lock()
                .unwrap()
                .release_stream(handle, self.flow, self.write_closed);
        }
    }
}

impl AsyncRead for TunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(handle) = self.handle else {
            return Poll::Ready(Ok(0));
        };
        self.table.0.lock().unwrap().poll_read(cx, handle, buf)
    }
}

impl AsyncWrite for TunStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let handle = self
            .handle
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.table.0.lock().unwrap().poll_write(cx, handle, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            if let Some(handle) = self.handle {
                self.table.0.lock().unwrap().close_write(handle);
            }
        }
        Poll::Ready(Ok(()))
    }
}
