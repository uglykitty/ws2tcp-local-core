use super::super::fake;
use anyhow::{Context, Result, ensure};
use std::{
    io,
    mem::zeroed,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: zero is valid for all sockaddr fields. The family selects the union arm.
    let mut addr: SOCKADDR_INET = unsafe { zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            addr.Ipv4.sin_family = AF_INET;
            addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            addr.Ipv6.sin6_family = AF_INET6;
            addr.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    addr
}

pub(super) fn best(ip: IpAddr) -> io::Result<MIB_IPFORWARD_ROW2> {
    // SAFETY: no interface/source constraint; all out pointers are writable.
    unsafe {
        let mut row = zeroed();
        let mut source = zeroed();
        status(GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &sockaddr(ip),
            0,
            &mut row,
            &mut source,
        ))?;
        Ok(row)
    }
}

fn check_prefix(prefix: IP_ADDRESS_PREFIX, fake_ip: bool) -> Result<()> {
    let len = prefix.PrefixLength;
    ensure!(
        fake_ip || len != 1,
        "existing split default route conflicts with Wintun"
    );
    if !fake_ip {
        return Ok(());
    }
    // SAFETY: the OS supplies a tagged SOCKADDR_INET.
    unsafe {
        let ip = match prefix.Prefix.si_family {
            AF_INET if len >= 15 => IpAddr::V4(Ipv4Addr::from(
                prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )),
            AF_INET6 if len >= 111 => {
                IpAddr::V6(Ipv6Addr::from(prefix.Prefix.Ipv6.sin6_addr.u.Byte))
            }
            _ => return Ok(()),
        };
        ensure!(
            !fake::contains(ip),
            "Fake-IP pool conflicts with existing route {ip}/{len}"
        );
    }
    Ok(())
}

pub(super) struct Routes(Vec<MIB_IPFORWARD_ROW2>);
impl Routes {
    pub(super) fn new(fake_ip: bool) -> Result<Self> {
        // SAFETY: IP Helper allocates NumEntries contiguous rows, freed once after inspection.
        unsafe {
            let mut table = ptr::null_mut();
            status(GetIpForwardTable2(AF_UNSPEC, &mut table))?;
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let result = rows
                .iter()
                .try_for_each(|r| check_prefix(r.DestinationPrefix, fake_ip));
            FreeMibTable(table.cast());
            result?;
        }
        Ok(Self(Vec::new()))
    }

    fn add(&mut self, index: u32, ip: IpAddr, len: u8, next: SOCKADDR_INET) -> Result<()> {
        // SAFETY: InitializeIpForwardEntry sets defaults before the OS copies the row.
        unsafe {
            let mut row = zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceIndex = index;
            row.DestinationPrefix.Prefix = sockaddr(ip);
            row.DestinationPrefix.PrefixLength = len;
            row.NextHop = next;
            // A host exception lives on the uplink, so removing Wintun alone
            // cannot clean it up after an ungraceful process termination.
            if matches!(len, 32 | 128) {
                row.ValidLifetime = 120;
                row.PreferredLifetime = 120;
            }
            row.Metric = 0;
            row.Protocol = MIB_IPPROTO_NETMGMT;
            status(CreateIpForwardEntry2(&row))
                .with_context(|| format!("add Windows route {ip}/{len}"))?;
            self.0.push(row);
        }
        Ok(())
    }

    pub(super) fn bypass(&mut self, ip: IpAddr) -> Result<()> {
        let row = best(ip).with_context(|| format!("find original route to {ip}"))?;
        // LAN, loopback and existing host routes already outrank the /1 pairs.
        if row.DestinationPrefix.PrefixLength == 0 {
            self.add(
                row.InterfaceIndex,
                ip,
                if ip.is_ipv4() { 32 } else { 128 },
                row.NextHop,
            )?;
        }
        Ok(())
    }

    pub(super) fn renew_bypasses(&self) -> Result<()> {
        for row in &self.0 {
            if matches!(row.DestinationPrefix.PrefixLength, 32 | 128) {
                // SAFETY: this is a fully initialized row installed by add().
                status(unsafe { SetIpForwardEntry2(row) }).context("renew Windows bypass route")?;
            }
        }
        Ok(())
    }

    pub(super) fn configure(
        &mut self,
        index: u32,
        v4: Ipv4Addr,
        v6: Ipv6Addr,
        intercept_dns: bool,
    ) -> Result<()> {
        for ip in [IpAddr::V4(v4), IpAddr::V6(v6)] {
            // SAFETY: the new Wintun adapter owns both interface rows and addresses.
            // Closing the adapter removes even a partially configured address set.
            unsafe {
                let mut iface = zeroed();
                InitializeIpInterfaceEntry(&mut iface);
                iface.InterfaceIndex = index;
                iface.Family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
                status(GetIpInterfaceEntry(&mut iface)).context("read Wintun interface")?;
                iface.NlMtu = 1500;
                if intercept_dns {
                    iface.UseAutomaticMetric = 0;
                    iface.Metric = 1;
                }
                iface.DadTransmits = 0;
                if ip.is_ipv4() {
                    iface.SitePrefixLength = 0;
                }
                status(SetIpInterfaceEntry(&mut iface)).context("set Wintun MTU")?;
                let mut addr = zeroed();
                InitializeUnicastIpAddressEntry(&mut addr);
                addr.InterfaceIndex = index;
                addr.Address = sockaddr(ip);
                addr.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
                addr.DadState = IpDadStatePreferred;
                status(CreateUnicastIpAddressEntry(&addr))
                    .with_context(|| format!("assign {ip}"))?;
            }
        }
        Ok(())
    }

    pub(super) fn fake_ranges(&mut self, index: u32) -> Result<()> {
        self.add(
            index,
            Ipv4Addr::from(fake::BASE).into(),
            15,
            sockaddr(Ipv4Addr::UNSPECIFIED.into()),
        )?;
        self.add(
            index,
            Ipv6Addr::from(fake::BASE6).into(),
            111,
            sockaddr(Ipv6Addr::UNSPECIFIED.into()),
        )
    }

    pub(super) fn split_defaults(&mut self, index: u32) -> Result<()> {
        for base in [0, 1u32 << 31] {
            self.add(
                index,
                Ipv4Addr::from(base).into(),
                1,
                sockaddr(Ipv4Addr::UNSPECIFIED.into()),
            )?;
        }
        for base in [0, 1u128 << 127] {
            self.add(
                index,
                Ipv6Addr::from(base).into(),
                1,
                sockaddr(Ipv6Addr::UNSPECIFIED.into()),
            )?;
        }
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for row in self.0.iter().rev() {
            // SAFETY: only rows successfully installed by this guard are removed.
            if let Err(err) = status(unsafe { DeleteIpForwardEntry2(row) }) {
                tracing::warn!(%err, "could not remove Windows TUN route");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_routes_and_fake_pool_conflicts() {
        for (ip, bits) in [("198.19.255.254", 32), ("fd53:7773:3274::f", 128)] {
            let mut prefix = IP_ADDRESS_PREFIX {
                Prefix: sockaddr(ip.parse().unwrap()),
                PrefixLength: bits,
            };
            assert!(check_prefix(prefix, true).is_err());
            assert!(check_prefix(prefix, false).is_ok());
            prefix.PrefixLength = 1;
            assert!(check_prefix(prefix, false).is_err());
            assert!(check_prefix(prefix, true).is_ok());
            prefix.PrefixLength = 0;
            assert!(check_prefix(prefix, true).is_ok());
        }
    }
}
