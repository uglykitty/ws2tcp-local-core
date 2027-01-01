#[cfg(target_vendor = "apple")]
pub(crate) mod apple;
mod fake;
#[cfg(target_os = "linux")]
mod linux;
pub(crate) mod resolver;
#[cfg(not(target_vendor = "apple"))]
mod system_dns;
#[cfg(windows)]
mod windows;
use resolver::Resolver;
#[cfg(all(windows, feature = "tun-service"))]
pub use windows::broker;

use crate::service::{GatewayForwarder, TunTarget};
#[cfg(not(target_vendor = "apple"))]
use crate::{Http3Mode, ProxyMode, Settings, service::run_with_ingress};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::{sync::mpsc, task::JoinSet};

// Packet boundaries are preserved. Platforms own interface setup, bypass and cleanup.
trait PacketDevice {
    async fn receive(&self, packet: &mut [u8]) -> std::io::Result<usize>;
    async fn send(&self, packet: &[u8]) -> std::io::Result<usize>;
}

const MAX_FLOWS: usize = 1024;
type Flow = (SocketAddr, SocketAddr);

/// Dual-stack TUN options. The caller chooses the forwarding policy in [Settings].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunConfig {
    /// Local IPv4 address of the temporary adapter.
    pub address: Ipv4Addr,
    /// Local IPv6 address of the temporary adapter.
    pub address6: Ipv6Addr,
    /// Intercept port 53 using the system DNS snapshot. Fake-IP implies interception.
    pub dns_hijack: bool,
    /// Synthesize DNS addresses and restore names before routing.
    pub fake_ip: bool,
    /// Also start the HTTP proxy on the configured listen address.
    pub enable_http: bool,
    /// Delegate only adapter and route operations to the installed Windows service.
    #[cfg(all(windows, feature = "tun-service"))]
    pub use_service: bool,
}

const DEFAULT_V6: Ipv6Addr = Ipv6Addr::new(0xfd53, 0x7773, 0x3274, 0, 0, 0, 0, 1);

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            address: Ipv4Addr::new(198, 18, 0, 1),
            address6: DEFAULT_V6,
            dns_hijack: true,
            fake_ip: true,
            enable_http: true,
            #[cfg(all(windows, feature = "tun-service"))]
            use_service: false,
        }
    }
}

#[cfg(not(target_vendor = "apple"))]
/// Run TUN and optional HTTP/SOCKS listeners with a shared gateway and shutdown.
/// Requires CAP_NET_ADMIN on Linux or Administrator and wintun.dll on Windows.
/// Dropping the future releases the adapter and its routes.
pub async fn run_proxy_with_tun(
    settings: Settings,
    config: TunConfig,
    shutdown: impl Future<Output = ()>,
    mode_updates: mpsc::UnboundedReceiver<ProxyMode>,
    http3_updates: mpsc::UnboundedReceiver<Http3Mode>,
) -> Result<()> {
    let resolver = config.resolver()?;
    run_with_ingress(
        settings,
        shutdown,
        mode_updates,
        http3_updates,
        config.enable_http,
        move |gateway| run(config, resolver, gateway),
    )
    .await
}

#[cfg(not(target_vendor = "apple"))]
impl TunConfig {
    fn resolver(self) -> Result<Option<Resolver>> {
        let Self {
            address,
            address6,
            dns_hijack,
            fake_ip,
            ..
        } = self;
        ensure!(
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_broadcast(),
            "invalid TUN address {address}"
        );
        ensure!(
            !address6.is_unspecified()
                && !address6.is_loopback()
                && !address6.is_multicast()
                && !address6.is_unicast_link_local()
                && address6.to_ipv4_mapped().is_none(),
            "invalid IPv6 TUN address {address6}"
        );
        if !dns_hijack && !fake_ip {
            return Ok(None);
        }
        let server = system_dns::servers()?
            .into_iter()
            .find_map(|server| Resolver::new(server, fake_ip, address, address6).ok())
            .context("no usable system DNS server for TUN")?;
        Ok(Some(server))
    }
}

#[cfg(not(target_vendor = "apple"))]
async fn run(
    config: TunConfig,
    resolver: Option<Resolver>,
    gateway: GatewayForwarder,
) -> Result<()> {
    let TunConfig {
        address,
        address6,
        fake_ip,
        ..
    } = config;
    #[cfg(target_os = "linux")]
    let hops = if gateway.0.routing_rules.is_direct() && gateway.0.upstream_proxy.is_none() {
        Vec::new()
    } else {
        gateway.next_hops().await?
    };
    #[cfg(windows)]
    let hops = gateway.next_hops().await?;
    for hop in &hops {
        let ip = hop.ip().to_canonical();
        ensure!(
            ip != address && ip != address6 && !(fake_ip && fake::contains(ip)),
            "TUN would capture gateway or upstream {ip}"
        );
    }
    #[cfg(all(windows, feature = "tun-service"))]
    if config.use_service {
        return broker::run(config, gateway, resolver, hops).await;
    }
    #[cfg(windows)]
    let dev = windows::open(
        address,
        address6,
        fake_ip,
        gateway.0.routing_rules.capture_all(fake_ip),
        &hops,
        resolver.as_ref().map(|r| r.upstream),
        gateway.0.upstream_proxy.is_some(),
    )?;
    #[cfg(target_os = "linux")]
    let dev = linux::open(
        address,
        address6,
        fake_ip,
        gateway.0.routing_rules.capture_all(fake_ip),
    )?;
    tracing::info!(%address, %address6, "dual-stack TUN ready");
    #[cfg(windows)]
    tokio::select! {
        result = dev.maintain(&gateway) => result,
        result = serve(&dev, gateway.clone(), resolver, dev.outbound) => result,
    }
    #[cfg(target_os = "linux")]
    tokio::select! {
        result = dev.maintain(&gateway) => result,
        result = serve(&dev, gateway.clone(), resolver) => result,
    }
}

fn proxy_real_ip(gateway: &GatewayForwarder, dst: SocketAddr, fake_ip: bool) -> bool {
    if fake_ip {
        gateway.0.routing_rules.is_global()
    } else {
        gateway.should_proxy(&dst.ip().to_string())
    }
}

// A lease carries the original name. Select the exit when the flow opens.
fn target(dst: SocketAddr, name: Option<&str>, proxy_real: impl FnOnce() -> bool) -> TunTarget {
    if let Some(host) = name {
        TunTarget::Domain(host.to_owned(), dst.port())
    } else if proxy_real() {
        TunTarget::Gateway(dst)
    } else {
        TunTarget::Direct(dst)
    }
}

// Diagnostic timers can mask missed wakeups. Await the operation directly.
async fn trace_io<F: Future>(stage: &'static str, seq: u64, operation: F) -> F::Output {
    if !tracing::enabled!(tracing::Level::TRACE) {
        return operation.await;
    }
    let start = tokio::time::Instant::now();
    tracing::trace!(stage, seq, "TUN I/O start");
    let value = operation.await;
    let elapsed_us = start.elapsed().as_micros() as u64;
    tracing::trace!(stage, seq, elapsed_us, "TUN I/O ready");
    value
}

// Match the stack's IP protocol field (IPv6 base header only).
fn input_protocol(packet: &[u8]) -> &'static str {
    let field = match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(9),
        Some(6) => packet.get(6),
        _ => None,
    };
    match field {
        Some(6) => "TCP",
        Some(17) => "UDP",
        Some(1) => "ICMP",
        Some(58) => "ICMPv6",
        Some(_) => "other",
        None => "unknown",
    }
}

// Both streams are required. Propagate EOF instead of disabling a select!
// branch or polling a closed stream again.
async fn next_required<T>(
    protocol: &'static str,
    round: u64,
    next: impl Future<Output = Option<T>>,
) -> Result<T> {
    match next.await {
        Some(item) => Ok(item),
        None => {
            tracing::trace!(protocol, round, "TUN receive returned None");
            bail!("TUN {protocol} receive stream closed at round {round}")
        }
    }
}

type Reply = (Vec<u8>, SocketAddr, SocketAddr);

async fn enqueue_reply(tx: &mpsc::Sender<Reply>, reply: Reply) -> Result<()> {
    let (src, dst) = (reply.1, reply.2);
    tracing::trace!(%src, %dst, bytes = reply.0.len(), remaining = tx.capacity(), "UDP enqueue start");
    tx.send(reply).await?;
    tracing::trace!(%src, %dst, remaining = tx.capacity(), "UDP enqueue complete");
    Ok(())
}

async fn serve(
    dev: &impl PacketDevice,
    gateway: GatewayForwarder,
    resolver: Option<Resolver>,
    #[cfg(windows)] outbound: windows::outbound::Outbound,
) -> Result<()> {
    if let Some(dns) = &resolver
        && let Some(pool) = &dns.pool
    {
        let mut pool = pool.lock().unwrap();
        pool.family = gateway.0.fake_ip_family;
        let url = url::Url::parse(gateway.0.gateway.base())?;
        for host in [
            url.host_str(),
            gateway.0.upstream_proxy.as_ref().map(|p| p.endpoint().0),
        ]
        .into_iter()
        .flatten()
        {
            pool.transport_hosts
                .push(host.trim_end_matches('.').to_ascii_lowercase());
        }
        ensure!(
            *gateway.0.tun_dns.get_or_init(|| dns.upstream) == dns.upstream,
            "conflicting TUN DNS servers"
        );
    }
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .mtu(1500)
        .enable_tcp(true)
        .enable_udp(true)
        .build()?;
    let mut runner = runner.context("missing TCP runner")?;
    let mut tcp = tcp.context("missing TCP listener")?;
    let (mut datagrams, mut replies) = udp.context("missing UDP socket")?.split();
    let (mut sink, mut packets) = stack.split();
    let mut buf = vec![0; 65535];
    let input = async {
        let mut seq = 0u64;
        loop {
            let n = trace_io("dev.receive", seq, dev.receive(&mut buf)).await?;
            tracing::trace!(
                seq,
                bytes = n,
                protocol = input_protocol(&buf[..n]),
                "TUN input"
            );
            ensure!(n > 0, "TUN closed");
            trace_io("sink.send", seq, sink.send(buf[..n].to_vec())).await?;
            seq += 1;
        }
    };
    let output = async {
        let mut seq = 0u64;
        while let Some(packet) = trace_io("packets.next", seq, packets.next()).await {
            let packet = packet?;
            tracing::trace!(seq, bytes = packet.len(), "TUN output");
            let n = trace_io("dev.send", seq, dev.send(&packet)).await?;
            seq += 1;
            ensure!(n == packet.len(), "short TUN write");
        }
        bail!("stack output closed")
    };
    tokio::pin!(input, output);
    let mut flows = HashMap::<Flow, mpsc::Sender<Vec<u8>>>::new();
    let (tx, mut rx) = mpsc::channel(256);
    // Keep draining stack output while the UDP writer waits for capacity.
    let udp_output = async {
        let mut seq = 0u64;
        while let Some(reply) = trace_io("rx.recv", seq, rx.recv()).await {
            trace_io("replies.send", seq, replies.send(reply)).await?;
            seq += 1;
        }
        bail!("UDP reply channel closed")
    };
    tokio::pin!(udp_output);
    let fake_ip = resolver.as_ref().is_some_and(|r| r.pool.is_some());
    let mut tasks = JoinSet::new();
    // Sample on normal loop progress without waking the I/O task.
    let mut last_health = None::<tokio::time::Instant>;
    let mut round = 0u64;
    loop {
        // Re-entry counts completed rounds, including branches using continue.
        if round != 0 {
            tracing::trace!(completed = round, "TUN select complete");
        }
        round = round.wrapping_add(1);
        if tracing::enabled!(tracing::Level::TRACE)
            && last_health.is_none_or(|last| last.elapsed().as_secs() >= 30)
        {
            last_health = Some(tokio::time::Instant::now());
            tracing::trace!(
                tasks = tasks.len(),
                udp_flows = flows.len(),
                reply_capacity = tx.capacity(),
                "TUN health"
            );
        }
        tokio::select! {
            result = &mut runner => { result?; bail!("TCP runner stopped") }
            result = &mut input => return result,
            result = &mut output => return result,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                let (flow, result): (Option<Flow>, Result<()>) = result?;
                tracing::trace!(round, success = result.is_ok(), "TUN task joined");
                if let Some(key) = flow && flows.get(&key).is_some_and(|sender| sender.is_closed()) {
                    flows.remove(&key);
                }
                if let Err(err) = result {
                    tracing::warn!(error = %format_args!("{err:#}"), "TUN flow ended");
                }
            }
            received = next_required("TCP", round, tcp.next()) => {
                let (stream, src, dst) = received?;
                tracing::trace!(round, %src, %dst, tasks = tasks.len(), at_limit = tasks.len() >= MAX_FLOWS, "TUN TCP accept");
                if tasks.len() < MAX_FLOWS {
                    let gateway = gateway.clone();
                    let dns = resolver.clone();
                    tasks.spawn(async move {
                        let result = async {
                            if let Some(dns) = &dns && dst.port() == 53 {
                                return dns.tcp(stream).await;
                            }
                            let lease = dns.as_ref().map(|d| d.lease(dst)).transpose()?.flatten();
                            if let Some(host)=lease.as_deref() {
                                return gateway.tcp_lease(stream,src,dst,host).await;
                            }
                            let route = target(dst, None, || proxy_real_ip(&gateway, dst, fake_ip));
                            #[cfg(windows)]
                            if let TunTarget::Direct(addr) = route && !outbound.via_proxy {
                                return outbound.tcp(stream, addr).await;
                            }
                            gateway.tcp(stream, route).await
                        }.await;
                        tracing::trace!(%src, %dst, success = result.is_ok(), "TCP task finished");
                        (None, result)
                    });
                }
            }
            received = next_required("UDP", round, datagrams.next()) => {
                let (data, src, dst) = received?;
                tracing::trace!(round, %src, %dst, bytes = data.len(), tasks = tasks.len(), "TUN UDP received");
                if let Some(dns) = &resolver && dst.port() == 53 {
                    if tasks.len() < MAX_FLOWS {
                        let dns = dns.clone();
                        let tx = tx.clone();
                        tasks.spawn(async move {
                            let result = async {
                                let reply = dns.answer(&data, false).await?;
                                enqueue_reply(&tx, (reply, dst, src)).await?;
                                Ok(())
                            }.await;
                            tracing::trace!(%src, %dst, success = result.is_ok(), "DNS task finished");
                            (None, result)
                        });
                    }
                    continue;
                }
                let key = (src, dst);
                if flows.get(&key).is_none_or(mpsc::Sender::is_closed) {
                    if tasks.len() >= MAX_FLOWS { continue; }
                    let (sender, inbound) = mpsc::channel(32);
                    flows.insert(key, sender);
                    let gateway = gateway.clone();
                    let tx = tx.clone();
                    let dns = resolver.clone();
                    tasks.spawn(async move {
                        let result = async {
                            let lease = dns.as_ref().map(|d| d.lease(dst)).transpose()?.flatten();
                            let route = if let Some(host)=lease.as_deref() && !gateway.should_proxy(host) {
                                let server=dns.as_ref().context("missing TUN DNS")?.upstream;
                                let resolved=resolver::resolve(server,host,dst.port(),dst.is_ipv6()).await?;
                                TunTarget::Direct(resolved[0])
                            } else {
                                target(dst, lease.as_deref(), || proxy_real_ip(&gateway, dst, fake_ip))
                            };
                            #[cfg(windows)]
                            if let TunTarget::Direct(addr) = route {
                                return outbound.udp(addr, inbound, |bytes| async {
                                    enqueue_reply(&tx, (bytes, dst, src)).await?;
                                    Ok(())
                                }).await;
                            }
                            gateway.udp(route, inbound, |bytes| async {
                                enqueue_reply(&tx, (bytes, dst, src)).await?;
                                Ok(())
                            }).await
                        }.await;
                        tracing::trace!(%src, %dst, success = result.is_ok(), "UDP task finished");
                        (Some(key), result)
                    });
                }
                // Congestion in one UDP session must not stall unrelated flows.
                if let Err(err) = flows[&key].try_send(data) {
                    tracing::trace!(%src, %dst, error = %err, "UDP flow dropped datagram");
                }
            }
            result = &mut udp_output => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_listener_closure_is_an_error() -> Result<()> {
        let (_stack, runner, _, tcp) = StackBuilder::default().enable_tcp(true).build()?;
        let mut tcp = tcp.unwrap();
        drop(runner);
        let result = next_required("TCP", 7, tcp.next()).await;
        assert_eq!(
            result.err().unwrap().to_string(),
            "TUN TCP receive stream closed at round 7"
        );
        Ok(())
    }

    #[tokio::test]
    async fn udp_closure_is_reported_after_buffered_datagrams() -> Result<()> {
        let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build()?;
        let (mut datagrams, _) = udp.unwrap().split();
        let frame = vec![
            0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0x12, 0x34, 0,
            53, 0, 9, 0, 0, 42,
        ];
        stack.send(frame).await?;
        drop(stack);
        let (data, _, _) = next_required("UDP", 8, datagrams.next()).await?;
        assert_eq!(data, [42]);
        let err = next_required("UDP", 9, datagrams.next()).await.unwrap_err();
        assert_eq!(err.to_string(), "TUN UDP receive stream closed at round 9");
        Ok(())
    }

    #[test]
    fn leases_preserve_names_and_real_addresses_follow_mode() {
        for dst in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            let addr = dst.parse().unwrap();
            assert!(matches!(target(addr, None, || false), TunTarget::Direct(ip) if ip == addr));
            assert!(matches!(target(addr, None, || true), TunTarget::Gateway(ip) if ip == addr));
            assert!(
                matches!(target(addr, Some("proxy.test"), || panic!("rule recheck")), TunTarget::Domain(host,443) if host == "proxy.test")
            );
        }
    }

    #[cfg(not(target_vendor = "apple"))]
    #[tokio::test]
    async fn spawnable_service_rejects_invalid_config_before_network_setup() -> Result<()> {
        let settings = Settings::resolve(crate::SettingsOverrides::default())?;
        let config = TunConfig {
            address: Ipv4Addr::UNSPECIFIED,
            ..TunConfig::default()
        };
        let (_, modes) = mpsc::unbounded_channel();
        let (_, http3) = mpsc::unbounded_channel();
        let result = tokio::spawn(run_proxy_with_tun(
            settings,
            config,
            std::future::pending(),
            modes,
            http3,
        ))
        .await?;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("invalid TUN address")
        );
        Ok(())
    }

    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn config_checks_dns_without_opening_an_adapter() {
        let mut config = TunConfig::default();
        assert!(config.dns_hijack && config.fake_ip);
        config.dns_hijack = false;
        config.fake_ip = false;
        assert!(config.resolver().unwrap().is_none());
        assert!(
            Resolver::new(
                "198.18.0.2:53".parse().unwrap(),
                true,
                config.address,
                config.address6
            )
            .is_err()
        );
        config.address6 = Ipv6Addr::LOCALHOST;
        assert!(config.resolver().is_err());
    }
}
