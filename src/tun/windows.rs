//! Wintun owns the temporary interface. IP Helper owns its active-store routes.
#[cfg(feature = "tun-service")]
pub mod broker;
pub(super) mod outbound;
mod routes;

use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    thread,
};
use tokio::sync::{Mutex, mpsc};
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use wintun::{Adapter, Session};

pub(super) struct Device {
    pub(super) outbound: outbound::Outbound,
    // Drop routes before closing the adapter, including on partial setup.
    full: std::sync::Mutex<Option<routes::Routes>>,
    _pools: routes::Routes,
    bypasses: Vec<std::net::IpAddr>,
    index: u32,
    fake_ip: bool,
    session: Arc<Session>,
    input: Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    reader: Option<thread::JoinHandle<()>>,
}

pub(super) fn open(
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    fake_ip: bool,
    global: bool,
    hops: &[SocketAddr],
    dns: Option<SocketAddr>,
    via_proxy: bool,
) -> Result<Device> {
    ensure!(!hops.is_empty(), "no Windows gateway addresses");
    let path = std::env::current_exe()?.with_file_name("wintun.dll");
    // SAFETY: only load the matching Wintun distribution installed alongside
    // this executable. Never search the caller's working directory or PATH.
    let lib = unsafe { wintun::load_from_path(&path) }.with_context(|| {
        format!(
            "load {} (install the official Wintun DLL for this architecture)",
            path.display()
        )
    })?;
    let name = "ws2tcp-local";
    ensure!(
        Adapter::open(&lib, name).is_err(),
        "Wintun adapter {name} already in use"
    );
    let outbound = outbound::Outbound::detect(via_proxy);
    let mut routes = routes::Routes::new(fake_ip)?;
    let bypasses = hops
        .iter()
        .chain(dns.iter())
        .map(|a| a.ip().to_canonical())
        .collect();
    let adapter = Adapter::create(&lib, name, name, None)
        .context("create Wintun adapter (run as Administrator)")?;
    let session = Arc::new(adapter.start_session(4 * 1024 * 1024)?);
    let index = adapter.get_adapter_index()?;
    routes.configure(index, v4, v6, dns.is_some())?;
    if fake_ip {
        routes.fake_ranges(index)?;
    }
    if dns.is_some() {
        let peer = super::fake::DNS_PEER;
        ensure!(
            peer != v4 && routes::best(peer.into())?.InterfaceIndex == index,
            "Wintun DNS address {peer} conflicts with an existing address or route"
        );
        adapter
            .set_dns_servers(&[peer.into()])
            .context("set Wintun DNS server")?;
        tracing::info!(%peer, "Wintun DNS interception enabled");
    }
    let (tx, rx) = mpsc::channel(256);
    // A blocking Wintun wait must not stall the single-thread Tokio runtime.
    let read = session.clone();
    let reader = thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            while !tx.is_closed() {
                let item = read
                    .receive_blocking()
                    .map(|p| p.bytes().to_vec())
                    .map_err(io::Error::other);
                let failed = item.is_err();
                if tx.blocking_send(item).is_err() || failed {
                    break;
                }
            }
        })?;
    tracing::info!(index, "Wintun routes installed");
    let device = Device {
        outbound,
        _pools: routes,
        full: std::sync::Mutex::new(None),
        bypasses,
        index,
        fake_ip,
        session,
        input: Mutex::new(rx),
        reader: Some(reader),
    };
    device.set_global(global)?;
    Ok(device)
}

impl Device {
    // The pool routes stay live during transitions. Dropping only the full
    // guard removes split defaults first, then the uplink exceptions.
    fn set_global(&self, global: bool) -> Result<()> {
        let mut full = self.full.lock().unwrap();
        if !self.fake_ip || global {
            if full.is_none() {
                let mut routes = routes::Routes::new(false)?;
                for &ip in &self.bypasses {
                    routes.bypass(ip)?;
                }
                routes.split_defaults(self.index)?;
                *full = Some(routes);
            }
        } else {
            *full = None;
        }
        tracing::info!(
            index = self.index,
            full_capture = full.is_some(),
            "Wintun routing updated"
        );
        Ok(())
    }

    fn renew(&self) -> Result<()> {
        if let Some(routes) = self.full.lock().unwrap().as_ref() {
            routes.renew_bypasses()?;
        }
        Ok(())
    }

    pub(super) async fn maintain(&self, gateway: &crate::service::GatewayForwarder) -> Result<()> {
        let rules = &gateway.0.routing_rules;
        let mut changes = rules.mode_changes.subscribe();
        let update = async {
            loop {
                self.set_global(rules.is_global())?;
                changes.changed().await?;
            }
        };
        let renew = async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                self.renew()?;
                check_gateway(self.index, gateway).await?;
            }
        };
        tokio::select! { r=update => r, r=renew => r }
    }
}

async fn check_gateway(index: u32, gateway: &crate::service::GatewayForwarder) -> Result<()> {
    // A DNS rotation must not turn the tunnel transport into its own input.
    if let Ok(Ok(hops)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), gateway.next_hops()).await
    {
        for hop in hops {
            ensure!(
                routes::best(hop.ip().to_canonical())?.InterfaceIndex != index,
                "gateway route changed to Wintun; restart to refresh bypasses"
            );
        }
    }
    Ok(())
}

impl Drop for Device {
    fn drop(&mut self) {
        self.input.get_mut().close();
        let _ = self.session.shutdown();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl super::PacketDevice for Device {
    async fn receive(&self, packet: &mut [u8]) -> io::Result<usize> {
        let bytes = self
            .input
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof)??;
        let dst = packet
            .get_mut(..bytes.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        dst.copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        let size = u16::try_from(packet.len()).map_err(io::Error::other)?;
        loop {
            match self.session.allocate_send_packet(size) {
                Ok(mut buf) => {
                    buf.bytes_mut().copy_from_slice(packet);
                    self.session.send_packet(buf);
                    return Ok(packet.len());
                }
                Err(wintun::Error::Io(e))
                    if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }
}
