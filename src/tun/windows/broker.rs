//! One local pipe per TUN session. Only routing settings and IP frames cross it.
//! Authentication, rule files, DNS resolution and outbound sockets stay in the GUI.
use super::{check_gateway, outbound::Outbound};
use crate::{
    TunConfig,
    service::GatewayForwarder,
    tun::{PacketDevice, Resolver, fake, serve},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{io, net::SocketAddr, os::windows::io::AsRawHandle, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer},
    sync::Mutex,
    time::{sleep, timeout},
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Storage::FileSystem::SECURITY_IDENTIFICATION, System::Pipes::GetNamedPipeServerProcessId,
};

pub const NAME: &str = "ws2tcp-local-tun";
pub const PIPE: &str = r"\\.\pipe\ws2tcp-local-tun-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    hops: Vec<SocketAddr>,
    dns_hijack: bool,
    fake_ip: bool,
    global: bool,
}

// Length-delimited frames cap allocations even for a malformed client.
async fn read_frame(reader: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> io::Result<usize> {
    let n = reader.read_u16().await? as usize;
    if n == 0 || n > buf.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    reader.read_exact(&mut buf[..n]).await?;
    Ok(n)
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    writer
        .write_u16(data.len().try_into().map_err(io::Error::other)?)
        .await?;
    writer.write_all(data).await
}

/// The service supplies a connected, access-controlled pipe. Closing it tears down
/// the adapter, even when the GUI exits without sending a stop command.
pub async fn serve_client(mut pipe: NamedPipeServer) -> Result<()> {
    let mut buf = [0; 4096];
    let n = timeout(Duration::from_secs(5), read_frame(&mut pipe, &mut buf)).await??;
    let request: Request = serde_json::from_slice(&buf[..n])?;
    let config = TunConfig {
        dns_hijack: request.dns_hijack,
        fake_ip: request.fake_ip,
        ..TunConfig::default()
    };
    let resolver = config.resolver()?;
    ensure!(
        (1..=64).contains(&request.hops.len()),
        "invalid route count"
    );
    for hop in &request.hops {
        let ip = hop.ip().to_canonical();
        ensure!(
            !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != config.address
                && ip != config.address6
                && !(config.fake_ip && fake::contains(ip)),
            "invalid next hop"
        );
    }
    let dev = match super::open(
        config.address,
        config.address6,
        config.fake_ip,
        request.global,
        &request.hops,
        resolver.as_ref().map(|r| r.upstream),
        false,
    ) {
        Ok(dev) => dev,
        Err(err) => {
            write_frame(&mut pipe, format!("error: {err:#}").as_bytes()).await?;
            return Err(err);
        }
    };
    let index = dev.session.get_adapter().get_adapter_index()?;
    write_frame(&mut pipe, &index.to_be_bytes()).await?;
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let receive = async {
        let mut buf = vec![0; 65535];
        loop {
            let n = dev.receive(&mut buf).await?;
            write_frame(&mut writer, &buf[..n]).await?;
        }
    };
    let send = async {
        let mut buf = vec![0; 65535];
        loop {
            let n = read_frame(&mut reader, &mut buf).await?;
            // One-byte mode updates cannot be confused with valid IP packets.
            if n == 1 && config.fake_ip && buf[0] <= 1 {
                dev.set_global(buf[0] == 1)?;
                continue;
            }
            // Only return TCP/UDP replies addressed to our two interface IPs.
            let valid = match buf[0] >> 4 {
                4 => n >= 20 && buf[16..20] == config.address.octets() && matches!(buf[9], 6 | 17),
                6 => n >= 40 && buf[24..40] == config.address6.octets() && matches!(buf[6], 6 | 17),
                _ => false,
            };
            ensure!(valid, "invalid TUN reply");
            timeout(Duration::from_secs(5), dev.send(&buf[..n])).await??;
        }
    };
    let renew = async {
        loop {
            dev.renew()?;
            sleep(Duration::from_secs(30)).await;
        }
    };
    tokio::select! { result = receive => result, result = send => result, result = renew => result }
}

struct Remote {
    reader: Mutex<ReadHalf<NamedPipeClient>>,
    writer: Mutex<WriteHalf<NamedPipeClient>>,
}

impl PacketDevice for Remote {
    async fn receive(&self, packet: &mut [u8]) -> io::Result<usize> {
        read_frame(&mut *self.reader.lock().await, packet).await
    }
    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        write_frame(&mut *self.writer.lock().await, packet).await?;
        Ok(packet.len())
    }
}

async fn connect() -> Result<NamedPipeClient> {
    let mut started = false;
    loop {
        if let Some(pipe) = try_connect(&mut started)? {
            return Ok(pipe);
        }
        sleep(Duration::from_millis(100)).await;
    }
}

// SCM handles are thread-local and must not cross an await in the FFI runtime.
fn try_connect(started: &mut bool) -> Result<Option<NamedPipeClient>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager
        .open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)
        .context("open TUN service for the authorized Windows account")?;
    let status = service.query_status()?;
    match status.current_state {
        ServiceState::Stopped if *started => bail!("TUN service stopped during startup"),
        ServiceState::Stopped => {
            service.start::<&str>(&[])?;
            *started = true;
        }
        ServiceState::Running => {
            match ClientOptions::new()
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(PIPE)
            {
                Ok(pipe) => {
                    let mut pid = 0;
                    // SAFETY: pipe is open and pid points to a writable DWORD.
                    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as _, &mut pid) }
                        == 0
                    {
                        return Err(io::Error::last_os_error().into());
                    }
                    ensure!(
                        pid != 0 && Some(pid) == service.query_status()?.process_id,
                        "unexpected TUN pipe server"
                    );
                    return Ok(Some(pipe));
                }
                Err(err) if matches!(err.raw_os_error(), Some(2 | 231)) => (),
                Err(err) => return Err(err.into()),
            }
        }
        ServiceState::StartPending | ServiceState::StopPending => (),
        _ => bail!("TUN service unavailable"),
    }
    Ok(None)
}

pub(in crate::tun) async fn run(
    config: TunConfig,
    gateway: GatewayForwarder,
    resolver: Option<Resolver>,
    hops: Vec<SocketAddr>,
) -> Result<()> {
    let defaults = TunConfig::default();
    ensure!(
        config.address == defaults.address && config.address6 == defaults.address6,
        "service requires default TUN addresses"
    );
    let outbound = Outbound::detect(gateway.0.upstream_proxy.is_some());
    let mut pipe = timeout(Duration::from_secs(15), connect())
        .await
        .context("TUN service busy or unavailable")??;
    let rules = &gateway.0.routing_rules;
    let mut changes = rules.mode_changes.subscribe();
    let request = serde_json::to_vec(&Request {
        hops,
        dns_hijack: config.dns_hijack,
        fake_ip: config.fake_ip,
        global: rules.is_global(),
    })?;
    write_frame(&mut pipe, &request).await?;
    let mut reply = [0; 4096];
    let n = timeout(Duration::from_secs(30), read_frame(&mut pipe, &mut reply)).await??;
    ensure!(
        n == 4,
        "TUN service: {}",
        String::from_utf8_lossy(&reply[..n])
    );
    let index = u32::from_be_bytes(reply[..4].try_into()?);
    let (reader, writer) = tokio::io::split(pipe);
    let dev = Remote {
        reader: Mutex::new(reader),
        writer: Mutex::new(writer),
    };
    tracing::info!(index, "dual-stack TUN ready");
    let update = async {
        loop {
            changes.changed().await?;
            if config.fake_ip {
                dev.send(&[u8::from(rules.is_global())]).await?;
            }
        }
    };
    let monitor = async {
        loop {
            sleep(Duration::from_secs(30)).await;
            check_gateway(index, &gateway).await?;
        }
    };
    tokio::select! {
        result=update=>result,
        result=monitor=>result,
        result=serve(&dev,gateway.clone(),resolver,outbound)=>result,
    }
}
