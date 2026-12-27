//! Network Extension owns the interface, DNS settings and routes on Apple platforms.
use super::{GatewayForwarder, PacketDevice, Resolver, TunConfig, serve};
use anyhow::{Context, Result};
use std::{io, net::SocketAddr};
use tokio::sync::{Mutex, mpsc};

struct PacketFlow<W> {
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    write: W,
}

impl<W: Fn(&[u8]) -> bool> PacketDevice for PacketFlow<W> {
    async fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        buf.get_mut(..packet.len())
            .ok_or(io::ErrorKind::InvalidData)?
            .copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        if !(self.write)(packet) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(packet.len())
    }
}

/// Serve raw, unframed IP packets from NEPacketTunnelFlow. Call after gateway login
/// and before installing DNS settings so the transport hostname stays resolvable.
pub async fn run_packet_flow(
    gateway: GatewayForwarder,
    upstream: SocketAddr,
    incoming: mpsc::Receiver<Vec<u8>>,
    write: impl Fn(&[u8]) -> bool,
    ready: impl FnOnce(),
) -> Result<()> {
    let config = TunConfig::default();
    let dns = Resolver::new(upstream, true, config.address, config.address6)?;
    let url = url::Url::parse(gateway.0.gateway.base())?;
    let host = url.host_str().context("missing gateway host")?;
    if let Some(pool) = &dns.pool {
        pool.lock()
            .unwrap()
            .transport_hosts
            .push(host.trim_end_matches('.').to_ascii_lowercase());
    }
    let dev = PacketFlow {
        incoming: Mutex::new(incoming),
        write,
    };
    ready();
    serve(&dev, gateway, Some(dns)).await
}
