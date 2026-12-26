use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

pub(crate) const WAIT: Duration = Duration::from_secs(5);
const LIMIT: usize = 256;

/// Forward loopback UDP and TCP DNS queries until shutdown is signalled.
pub async fn run_dns_forwarder(
    listen: SocketAddr,
    upstream: SocketAddr,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(shutdown);
    ensure!(
        listen.ip().to_canonical().is_loopback() && listen.port() != 0,
        "DNS listener requires a loopback address and nonzero port"
    );
    ensure!(
        upstream.port() != 0
            && !upstream.ip().is_unspecified()
            && !(listen.ip().to_canonical() == upstream.ip().to_canonical()
                && listen.port() == upstream.port()),
        "invalid or recursive DNS upstream"
    );
    let tcp = TcpListener::bind(listen).await?;
    let udp = Arc::new(UdpSocket::bind(listen).await?);
    let mut buf = vec![0; 65535];
    let mut tasks = JoinSet::new();
    tracing::info!(%listen, %upstream, "DNS UDP/TCP forwarder ready");
    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = result { return Err(err.into()); }
            }
            packet = udp.recv_from(&mut buf), if tasks.len() < LIMIT => {
                let (n, peer) = packet?;
                if !query(&buf[..n]) { continue; }
                let socket = udp.clone();
                let data = buf[..n].to_vec();
                tasks.spawn(async move {
                    let _ = timeout(WAIT, forward_udp(socket, peer, upstream, data)).await;
                });
            }
            client = tcp.accept(), if tasks.len() < LIMIT => {
                let (stream, _) = client?;
                tasks.spawn(async move { let _ = forward_tcp(stream, upstream).await; });
            }
            _ = &mut shutdown => return Ok(()),
        }
    }
}

pub(crate) fn query(data: &[u8]) -> bool {
    data.len() >= 12 && data[2] & 0x80 == 0
}

fn matches_reply(request: &[u8], reply: &[u8]) -> bool {
    reply.len() >= 12 && reply[2] & 0x80 != 0 && reply[..2] == request[..2]
}

async fn forward_udp(
    local: Arc<UdpSocket>,
    peer: SocketAddr,
    upstream: SocketAddr,
    request: Vec<u8>,
) -> Result<()> {
    let reply = exchange_udp(upstream, &request).await?;
    local.send_to(&reply, peer).await?;
    Ok(())
}

pub(crate) async fn exchange_udp(upstream: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    // A connected socket per request isolates clients even for identical IDs.
    let socket = UdpSocket::bind(if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(upstream).await?;
    socket.send(request).await?;
    let mut reply = vec![0; 65535];
    loop {
        let n = socket.recv(&mut reply).await?;
        if matches_reply(request, &reply[..n]) {
            reply.truncate(n);
            return Ok(reply);
        }
    }
}

pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let len = stream.read_u16().await?;
    ensure!(len >= 12, "short DNS frame");
    let mut data = vec![0; len.into()];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

pub(crate) async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
    stream.write_u16(data.len() as u16).await?;
    stream.write_all(data).await?;
    Ok(())
}

async fn forward_tcp(mut client: TcpStream, upstream: SocketAddr) -> Result<()> {
    loop {
        let request = timeout(Duration::from_secs(30), read_frame(&mut client)).await??;
        ensure!(query(&request), "invalid DNS query");
        timeout(WAIT, async {
            let reply = exchange_tcp(upstream, &request).await?;
            write_frame(&mut client, &reply).await
        })
        .await??;
    }
}

pub(crate) async fn exchange_tcp(upstream: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let mut remote = TcpStream::connect(upstream).await?;
    write_frame(&mut remote, request).await?;
    let reply = read_frame(&mut remote).await?;
    ensure!(matches_reply(request, &reply), "invalid DNS response");
    Ok(reply)
}
