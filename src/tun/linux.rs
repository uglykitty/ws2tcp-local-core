use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

use anyhow::{Context, Result, ensure};
use tokio::io::{Interest, unix::AsyncFd};

use futures_util::TryStreamExt;
use rtnetlink::{
    Handle, IpVersion, LinkUnspec, RouteMessageBuilder,
    packet_route::{
        AddressFamily,
        address::{AddressAttribute, AddressFlags},
        link::{AfSpecInet6, AfSpecUnspec, In6AddrGenMode, LinkAttribute},
        route::{RouteAddress, RouteAttribute, RouteMessage, RouteScope},
        rule::{RuleAction, RuleAttribute as Attr, RuleFlags, RuleMessage, RuleUidRange},
    },
};

// Drop must finish cleanup even when the caller's Tokio runtime is shutting down.
fn netlink<T: Send>(work: impl AsyncFnOnce(Handle) -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()?
                    .block_on(async {
                        let (connection, handle, _) = rtnetlink::new_connection()?;
                        tokio::spawn(connection);
                        work(handle).await
                    })
            })
            .join()
            .map_err(|_| anyhow::anyhow!("netlink worker panicked"))?
    })
}

pub(super) fn open(
    address: Ipv4Addr,
    address6: Ipv6Addr,
    fake_ip: bool,
    global: bool,
) -> Result<Device> {
    let tun = OpenOptions::new()
        .custom_flags(libc::O_NONBLOCK)
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .context("open Linux TUN device")?;
    // SAFETY: a zeroed ifreq is valid. An empty name asks Linux for a fresh tun%d.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    // SAFETY: tun is open and req is writable for the full TUNSETIFF call.
    if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(std::io::Error::last_os_error()).context("create TUN (requires CAP_NET_ADMIN)");
    }
    let name: String = req
        .ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8 as char)
        .collect();
    // SAFETY: AsyncFd owns the File, and we never close or replace its descriptor
    // while registered. All subsequent reads and writes borrow the same File.
    let device = unsafe { AsyncFd::register(tun) }.context("register Linux TUN device")?;
    let mut policy = Policy(Vec::new());
    let index = netlink(async |handle| {
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            check_routes(&handle, family, fake_ip).await?;
        }
        let index = handle
            .link()
            .get()
            .match_name(name)
            .execute()
            .try_next()
            .await?
            .context("TUN interface disappeared")?
            .header
            .index;
        handle
            .address()
            .add(index, address.into(), 32)
            .execute()
            .await?;
        let mode =
            LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(vec![AfSpecInet6::AddrGenMode(
                In6AddrGenMode::None,
            )])]);
        handle
            .link()
            .set(
                LinkUnspec::new_with_index(index)
                    .append_extra_attribute(mode)
                    .build(),
            )
            .execute()
            .await?;
        handle
            .link()
            .set(LinkUnspec::new_with_index(index).mtu(1500).up().build())
            .execute()
            .await?;
        let mut addr = handle.address().add(index, address6.into(), 128);
        addr.message_mut().attributes.push(AddressAttribute::Flags(
            AddressFlags::Nodad | AddressFlags::Noprefixroute,
        ));
        addr.execute().await?;
        // SAFETY: geteuid takes no arguments and does not modify process state.
        let uid = unsafe { libc::geteuid() };
        for ip in [IpAddr::V4(address), IpAddr::V6(address6)] {
            if fake_ip {
                handle
                    .route()
                    .add(route(index, ip, true)?)
                    .execute()
                    .await?;
            }
            if global {
                handle
                    .route()
                    .add(route(index, ip, false)?)
                    .execute()
                    .await?;
            }
            policy
                .install(&handle, ip, uid)
                .await
                .with_context(|| format!("install TUN policy for {ip}"))?;
        }
        tracing::info!(uid, "TUN bypasses sockets owned by this UID");
        Ok(index)
    })
    .context("configure Linux TUN via rtnetlink")?;
    Ok(Device {
        index,
        addresses: [address.into(), address6.into()],
        global,
        fake_ip,
        _policy: policy,
        device,
    })
}

pub(super) struct Device {
    index: u32,
    addresses: [IpAddr; 2],
    global: bool,
    _policy: Policy,
    fake_ip: bool,
    device: AsyncFd<File>,
}

fn route(index: u32, ip: IpAddr, pool: bool) -> Result<RouteMessage> {
    let mut route = RouteMessageBuilder::<IpAddr>::new()
        .pref_source(ip)?
        .output_interface(index)
        .table_id(TABLE)
        .scope(RouteScope::Link);
    if pool {
        route = match ip {
            IpAddr::V4(_) => {
                route.destination_prefix(Ipv4Addr::from(super::fake::BASE).into(), 15)?
            }
            IpAddr::V6(_) => {
                route.destination_prefix(Ipv6Addr::from(super::fake::BASE6).into(), 111)?
            }
        };
    }
    Ok(route.build())
}

impl Device {
    // Keep pool routes live. A table miss falls through to normal system routing.
    fn set_defaults(&self, enable: bool) -> Result<()> {
        netlink(async |handle| {
            for ip in self.addresses {
                let default = route(self.index, ip, false)?;
                if enable {
                    handle.route().add(default).execute().await?;
                } else {
                    handle.route().del(default).execute().await?;
                }
            }
            Ok(())
        })
    }

    pub(super) async fn maintain(&self, gateway: &crate::service::GatewayForwarder) -> Result<()> {
        let rules = &gateway.0.routing_rules;
        let mut changes = rules.mode_changes.subscribe();
        let mut global = self.global;
        loop {
            let next = rules.capture_all(self.fake_ip);
            if global != next {
                self.set_defaults(next)
                    .context("update Linux TUN default routes")?;
                global = next;
            }
            changes.changed().await?;
        }
    }
}

impl super::PacketDevice for Device {
    async fn receive(&self, packet: &mut [u8]) -> std::io::Result<usize> {
        self.device
            .async_io(Interest::READABLE, |mut f| f.read(packet))
            .await
    }

    async fn send(&self, packet: &[u8]) -> std::io::Result<usize> {
        self.device
            .async_io(Interest::WRITABLE, |mut f| f.write(packet))
            .await
    }
}

const TABLE: u32 = 20265;

async fn check_routes(handle: &Handle, family: AddressFamily, fake_ip: bool) -> Result<()> {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    let mut routes = handle.route().get(query).execute();
    while let Some(route) = routes.try_next().await? {
        ensure!(
            !route.attributes.contains(&RouteAttribute::Table(TABLE)),
            "TUN policy table 20265 already in use"
        );
        if fake_ip {
            for attr in route.attributes {
                let bits = route.header.destination_prefix_length;
                let (ip, pool) = match attr {
                    RouteAttribute::Destination(RouteAddress::Inet(ip)) if bits >= 15 => {
                        (IpAddr::V4(ip), "198.18.0.0/15")
                    }
                    RouteAttribute::Destination(RouteAddress::Inet6(ip)) if bits >= 111 => {
                        (IpAddr::V6(ip), super::fake::PREFIX6)
                    }
                    _ => continue,
                };
                ensure!(
                    !super::fake::contains(ip),
                    "Fake-IP pool {pool} overlaps existing routes"
                );
            }
        }
    }
    Ok(())
}

fn expected_rules(ip: IpAddr, uid: u32) -> [RuleMessage; 2] {
    let mut source = RuleMessage::default();
    source.header.family = if ip.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    source.header.table = 252; // RT_TABLE_COMPAT for IDs wider than the header field.
    source.header.action = RuleAction::ToTable;
    source.attributes = vec![Attr::Table(TABLE), Attr::Protocol(247.into())];
    let mut bypass = source.clone();
    // Preserve reverse path checks for packets received from the TUN.
    source.header.src_len = if ip.is_ipv4() { 32 } else { 128 };
    source
        .attributes
        .extend([Attr::Priority(8999), Attr::Source(ip)]);
    bypass.header.flags = RuleFlags::Invert;
    bypass.attributes.extend([
        Attr::Priority(9000),
        Attr::UidRange(RuleUidRange {
            start: uid,
            end: uid,
        }),
    ]);
    [source, bypass]
}

// Kernel dumps reorder attributes and include the default suppression sentinel.
fn matches_rule(actual: &RuleMessage, expected: &RuleMessage) -> bool {
    actual.header == expected.header
        && expected
            .attributes
            .iter()
            .all(|a| actual.attributes.contains(a))
        && actual
            .attributes
            .iter()
            .all(|a| expected.attributes.contains(a) || *a == Attr::SuppressPrefixLen(u32::MAX))
}

struct Policy(Vec<RuleMessage>);

impl Policy {
    async fn install(&mut self, handle: &Handle, ip: IpAddr, uid: u32) -> Result<()> {
        let version = if ip.is_ipv4() {
            IpVersion::V4
        } else {
            IpVersion::V6
        };
        let expected = expected_rules(ip, uid);
        let mut stale = [false; 2];
        let mut rules = handle.rule().get(version).execute();
        while let Some(rule) = rules.try_next().await? {
            if rule
                .attributes
                .iter()
                .any(|a| matches!(a, Attr::Table(TABLE) | Attr::Priority(8999 | 9000)))
            {
                // SIGKILL leaves rules behind. Adopt only our own exact matches.
                let i = expected
                    .iter()
                    .position(|e| matches_rule(&rule, e))
                    .context("TUN policy table 20265 or priority 8999/9000 already in use")?;
                ensure!(!stale[i], "duplicate TUN policy rule");
                stale[i] = true;
            }
        }
        for (rule, exists) in expected.into_iter().zip(stale) {
            if !exists {
                let mut add = handle.rule().add();
                *add.message_mut() = rule.clone();
                add.execute().await?;
            }
            self.0.push(rule);
        }
        Ok(())
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        if self.0.is_empty() {
            return;
        }
        if let Err(err) = netlink(async |handle| {
            for rule in self.0.drain(..).rev() {
                if let Err(err) = handle.rule().del(rule).execute().await {
                    tracing::warn!(%err, "failed to remove TUN policy rule");
                }
            }
            Ok(())
        }) {
            tracing::warn!(%err, "failed to clean up TUN policy");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "run inside a fresh network namespace with CAP_NET_ADMIN"]
    async fn auto_global_routes() -> Result<()> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let prefixes = async || -> Result<Vec<u8>> {
            let mut query = RouteMessage::default();
            query.header.address_family = AddressFamily::Unspec;
            let mut dump = handle.route().get(query).execute();
            let mut bits = Vec::new();
            while let Some(r) = dump.try_next().await? {
                if r.attributes.contains(&RouteAttribute::Table(TABLE)) {
                    bits.push(r.header.destination_prefix_length);
                }
            }
            bits.sort();
            Ok(bits)
        };
        let dev = open(
            Ipv4Addr::new(198, 18, 0, 1),
            super::super::DEFAULT_V6,
            true,
            false,
        )?;
        assert_eq!(prefixes().await?, [15, 111]);
        dev.set_defaults(true)?;
        assert_eq!(prefixes().await?, [0, 0, 15, 111]);
        dev.set_defaults(false)?;
        assert_eq!(prefixes().await?, [15, 111]);
        drop(dev);
        assert!(prefixes().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "run inside a fresh network namespace with CAP_NET_ADMIN"]
    async fn tun_lifecycle() -> Result<()> {
        let create = || {
            open(
                Ipv4Addr::new(198, 18, 0, 1),
                super::super::DEFAULT_V6,
                true,
                false,
            )
        };
        let mut dev = create()?;
        dev._policy.0.clear(); // simulate SIGKILL
        drop(dev);
        drop(create()?);
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let snapshot = async || -> Result<Vec<RuleMessage>> {
            let mut rules = Vec::new();
            for version in [IpVersion::V4, IpVersion::V6] {
                let mut dump = handle.rule().get(version).execute();
                while let Some(rule) = dump.try_next().await? {
                    rules.push(rule);
                }
            }
            Ok(rules)
        };
        assert!(
            !snapshot()
                .await?
                .iter()
                .any(|r| r.attributes.contains(&Attr::Table(TABLE)))
        );

        // A foreign IPv6 rule must survive, and IPv4 must roll back.
        let mut conflict = handle
            .rule()
            .add()
            .v6()
            .priority(9000)
            .action(RuleAction::ToTable);
        let foreign = conflict.message_mut().clone();
        conflict.execute().await?;
        let before = snapshot().await?;
        let error = create().err().context("expected IPv6 conflict")?;
        assert!(
            format!("{error:#}").contains("priority 8999/9000"),
            "{error:#}"
        );
        assert_eq!(snapshot().await?, before);
        handle.rule().del(foreign).execute().await?;
        drop(create()?);
        Ok(())
    }
}
