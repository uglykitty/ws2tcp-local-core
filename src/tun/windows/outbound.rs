//! Auto mode must send direct flows on the original uplink, not back into TUN.
use super::routes::best;
use anyhow::Result;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpSocket, UdpSocket},
    sync::mpsc,
};
use windows_sys::Win32::Networking::WinSock::*;

#[derive(Clone, Copy)]
pub(in crate::tun) struct Outbound {
    pub(in crate::tun) via_proxy: bool,
    v4: Option<u32>,
    v6: Option<u32>,
}

impl Outbound {
    pub(super) fn detect(via_proxy: bool) -> Self {
        let v4 = best(Ipv4Addr::new(192, 0, 2, 1).into())
            .ok()
            .map(|r| r.InterfaceIndex);
        let probe = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let v6 = best(probe.into()).ok().map(|r| r.InterfaceIndex);
        // UDP connect selects a source on the original network without sending
        // a packet. A private source may still work via NAT, so keep both paths.
        let source = v6.and_then(|_| {
            let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
            socket.connect((probe, 443)).ok()?;
            Some(socket.local_addr().ok()?.ip())
        });
        let global_v6_source =
            matches!(source, Some(std::net::IpAddr::V6(ip)) if ip.segments()[0] & 0xe000 == 0x2000);
        tracing::info!(
            ?v4,
            ?v6,
            global_v6_source,
            "checked original uplinks before Wintun"
        );
        Self { via_proxy, v4, v6 }
    }

    fn bind(&self, socket: &impl AsRawSocket, addr: SocketAddr) -> io::Result<()> {
        // Winsock takes IPv4 indices in network order and IPv6 indices in host order.
        let (level, option, index) = if addr.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, self.v4.map(u32::to_be))
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, self.v6)
        };
        let index = index.ok_or(io::ErrorKind::NetworkUnreachable)?;
        // SAFETY: the socket and DWORD option value remain live across setsockopt.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                level,
                option,
                (&index as *const u32).cast(),
                4,
            )
        } == SOCKET_ERROR
        {
            // SAFETY: WSAGetLastError reads the calling thread's last socket error.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }

    pub(in crate::tun) async fn tcp(
        &self,
        mut client: impl AsyncRead + AsyncWrite + Unpin,
        addr: SocketAddr,
    ) -> Result<()> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        self.bind(&socket, addr)?;
        let mut remote = socket.connect(addr).await?;
        copy_bidirectional(&mut client, &mut remote).await?;
        Ok(())
    }

    pub(in crate::tun) async fn udp<F: Future<Output = Result<()>>>(
        &self,
        addr: SocketAddr,
        mut input: mpsc::Receiver<Vec<u8>>,
        mut reply: impl FnMut(Vec<u8>) -> F,
    ) -> Result<()> {
        let socket = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        self.bind(&socket, addr)?;
        socket.connect(addr).await?;
        let mut buf = vec![0; 65535];
        loop {
            tokio::select! {
                msg = input.recv() => {
                    let Some(data) = msg else { return Ok(()) };
                    socket.send(&data).await?;
                }
                n = socket.recv(&mut buf) => reply(buf[..n?].to_vec()).await?,
                _ = tokio::time::sleep(Duration::from_secs(60)) => return Ok(()),
            }
        }
    }
}
