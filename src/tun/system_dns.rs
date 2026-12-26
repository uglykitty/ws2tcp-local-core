//! Snapshot DNS before installing TUN routes. Never substitute a public resolver.
use anyhow::{Context, Result};
use std::net::{IpAddr, SocketAddr};

#[cfg(target_os = "linux")]
fn nameservers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            let ip = fields.next()?.parse::<IpAddr>().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) fn servers() -> Result<Vec<SocketAddr>> {
    let text =
        std::fs::read_to_string("/etc/resolv.conf").context("read system DNS configuration")?;
    let mut servers = nameservers(&text);
    // systemd-resolved runs under another UID, so its forwarded packets can
    // re-enter Linux policy routing. Prefer its underlying nameservers.
    if servers
        .first()
        .is_some_and(|s| matches!(s.ip(), IpAddr::V4(ip) if matches!(ip.octets(), [127,0,0,53|54])))
    {
        let direct = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
            .context("read systemd-resolved upstream DNS servers")?;
        servers = nameservers(&direct);
        servers.retain(|s| !s.ip().is_loopback());
    }
    Ok(servers)
}

#[cfg(windows)]
pub(super) fn servers() -> Result<Vec<SocketAddr>> {
    use std::{
        mem::size_of,
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV6},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::*,
    };
    let mut size = 15 * 1024u32;
    for _ in 0..3 {
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let head = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: storage is aligned and covers size bytes. All list nodes and
        // socket addresses are owned by storage until copied into Rust values.
        unsafe {
            let code = GetAdaptersAddresses(
                AF_UNSPEC.into(),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                ptr::null(),
                head,
                &mut size,
            );
            if code == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code as i32))
                    .context("read adapter DNS servers");
            }
            let mut servers = Vec::new();
            let mut next = head;
            while let Some(adapter) = next.as_ref() {
                next = adapter.Next;
                if adapter.OperStatus != IfOperStatusUp {
                    continue;
                }
                let mut dns = adapter.FirstDnsServerAddress;
                while let Some(node) = dns.as_ref() {
                    dns = node.Next;
                    let addr = node.Address.lpSockaddr;
                    let len = node.Address.iSockaddrLength;
                    if addr.is_null() || len < size_of::<SOCKADDR>() as i32 {
                        continue;
                    }
                    match (*addr).sa_family {
                        AF_INET if len >= size_of::<SOCKADDR_IN>() as i32 => {
                            let ip = Ipv4Addr::from(
                                (*addr.cast::<SOCKADDR_IN>())
                                    .sin_addr
                                    .S_un
                                    .S_addr
                                    .to_ne_bytes(),
                            );
                            servers.push(SocketAddr::new(IpAddr::V4(ip), 53));
                        }
                        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() as i32 => {
                            let v6 = &*addr.cast::<SOCKADDR_IN6>();
                            let ip = Ipv6Addr::from(v6.sin6_addr.u.Byte);
                            // Skip Windows' legacy placeholder resolvers.
                            if ip.segments()[..6] == [0xfec0, 0, 0, 0xffff, 0, 0] {
                                continue;
                            }
                            servers.push(SocketAddr::V6(SocketAddrV6::new(
                                ip,
                                53,
                                0,
                                v6.Anonymous.sin6_scope_id,
                            )));
                        }
                        _ => (),
                    }
                }
            }
            return Ok(servers);
        }
    }
    anyhow::bail!("adapter list changed while reading system DNS")
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn parses_nameservers_in_system_order() {
    let servers = nameservers(
        "# nameserver 10.0.0.1\nsearch test\nnameserver bad\n nameserver 10.1.1.1 # comment\nnameserver 2001:db8::1",
    );
    assert_eq!(
        servers,
        [
            "10.1.1.1:53".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:53".parse().unwrap()
        ]
    );
}
