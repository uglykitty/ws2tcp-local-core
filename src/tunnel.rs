use std::{
    collections::HashMap,
    io::IoSlice,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};

use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
        copy_bidirectional,
    },
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{Duration, Instant, timeout},
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{
        Error as WsError, Message,
        error::UrlError,
        handshake::client::Request,
        http::{HeaderName, HeaderValue, StatusCode},
        protocol::Role,
    },
};
use tracing::{debug, info};

use crate::{
    gateway::Gateway,
    http_proxy::read_proxy_request,
    http3::{self, Mode as Http3Mode},
    routing_rules::{RoutingRules, host_from_authority, split_authority},
    session::GatewayAuth,
    socks5::{self, Socks5Command, read_socks5_request},
    tls::insecure_websocket_connector,
    upstream::UpstreamProxy,
};

/// How long a UDP ASSOCIATE session (the whole association, or one of its per-destination
/// tunnels) may sit idle before it is torn down. UDP has no close signal, so something has
/// to reclaim sessions nobody is using any more; the router applies the same default to its
/// end of each `/udp:` tunnel.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Large enough for the maximum possible UDP payload (65507 bytes over IPv4/IPv6).
const UDP_DATAGRAM_BUFFER: usize = 65536;

#[derive(Debug, Clone)]
pub(crate) struct Config {
    #[cfg(any(
        all(feature = "tun", any(target_os = "linux", windows)),
        all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
    ))]
    pub(crate) tun_dns: std::sync::OnceLock<SocketAddr>,
    pub(crate) learning: Option<crate::Learning>,
    pub(crate) connect_timeout: Duration,
    pub(crate) gateway: Gateway,
    pub(crate) auth: GatewayAuth,
    pub(crate) buffer_size: usize,
    #[cfg(any(
        all(feature = "tun", any(target_os = "linux", windows)),
        all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
    ))]
    pub(crate) fake_ip_family: crate::FakeIpFamily,
    pub(crate) routing_rules: RoutingRules,
    pub(crate) insecure: bool,
    pub(crate) http3: http3::Switch,
    pub(crate) upstream_proxy: Option<Arc<UpstreamProxy>>,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
}

/// Raw streams and datagrams explicitly routed to the gateway by an ingress.
/// No HTTP or SOCKS framing is exchanged with the caller.
#[derive(Clone)]
pub struct GatewayForwarder(pub(crate) Arc<Config>);

/// Destination selected after resolving the original TUN packet's address.
pub enum TunTarget {
    Gateway(SocketAddr),
    Domain(String, u16),
    Direct(SocketAddr),
}

impl From<SocketAddr> for TunTarget {
    fn from(addr: SocketAddr) -> Self {
        Self::Gateway(addr)
    }
}

impl TunTarget {
    fn authority(&self) -> Result<String> {
        match self {
            Self::Gateway(addr) | Self::Direct(addr) => Ok(addr.to_string()),
            Self::Domain(name, port) => {
                anyhow::ensure!(
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)),
                    "invalid tunnel hostname"
                );
                Ok(format!("{name}:{port}"))
            }
        }
    }
}

impl GatewayForwarder {
    #[cfg(any(
        all(feature = "tun", any(target_os = "linux", windows)),
        all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
    ))]
    pub(crate) async fn tcp_lease(
        &self,
        client: impl AsyncRead + AsyncWrite + Unpin,
        src: SocketAddr,
        dst: SocketAddr,
        host: &str,
    ) -> Result<()> {
        use tracing::Instrument;
        let authority = TunTarget::Domain(host.to_owned(), dst.port()).authority()?;
        handle_tcp(
            client,
            src,
            authority,
            Vec::new(),
            "tun",
            ReplyStyle::Tun(dst.is_ipv6()),
            &self.0,
        )
        .instrument(crate::service::request_span())
        .await
        .with_context(|| format!("TUN TCP target=tcp:{host}:{}", dst.port()))
    }

    pub fn should_proxy(&self, host: &str) -> bool {
        self.0.routing_rules.should_proxy_host(host)
    }

    /// Resolve the next hop before installing any routes that could capture it.
    pub async fn next_hops(&self) -> Result<Vec<SocketAddr>> {
        let url = url::Url::parse(self.0.gateway.base())?;
        let (host, port) = match &self.0.upstream_proxy {
            Some(proxy) => proxy.endpoint(),
            None => (
                url.host_str().context("gateway has no host")?,
                url.port_or_known_default().context("missing port")?,
            ),
        };
        Ok(
            tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
                .await?
                .collect(),
        )
    }

    pub async fn tcp(
        &self,
        mut client: impl AsyncRead + AsyncWrite + Unpin,
        target: impl Into<TunTarget>,
    ) -> Result<()> {
        let target = target.into();
        let authority = target.authority()?;
        // Cached Fake-IP leases can still yield a domain after switching to direct.
        if matches!(target, TunTarget::Direct(_)) || self.0.routing_rules.is_direct() {
            let mut upstream = establish(self.0.connect_timeout, &authority, async {
                Ok(match &self.0.upstream_proxy {
                    Some(proxy) => {
                        let (host, port) = split_authority(&authority)?;
                        proxy.connect(host, port).await?
                    }
                    None => TcpStream::connect(&authority).await?,
                })
            })
            .await?;
            copy_bidirectional(&mut client, &mut upstream).await?;
            return Ok(());
        }
        let url = self.0.gateway.target_url(&authority);
        let websocket = connect_gateway(&self.0, &url).await?;
        proxy(client, websocket, Vec::new(), self.0.buffer_size, None).await
    }

    pub async fn udp<F: Future<Output = Result<()>>>(
        &self,
        target: impl Into<TunTarget>,
        inbound: mpsc::Receiver<Vec<u8>>,
        respond: impl FnMut(Vec<u8>) -> F,
    ) -> Result<()> {
        let target = target.into();
        let authority = target.authority()?;
        if matches!(target, TunTarget::Direct(_)) || self.0.routing_rules.is_direct() {
            run_udp_target_direct(&authority, inbound, "tun", respond).await
        } else {
            run_udp_target_gateway(&self.0, &authority, inbound, "tun", respond).await
        }
    }
}

/// How to acknowledge a tunneled connection to the client, which differs by the
/// listening protocol: HTTP CONNECT and SOCKS5 both need an explicit reply before
/// bytes start flowing, while an ordinary HTTP proxy request has no such reply of
/// its own (the origin server's response passes straight through the tunnel).
enum ReplyStyle {
    #[cfg(any(
        all(feature = "tun", any(target_os = "linux", windows)),
        all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
    ))]
    Tun(bool),
    HttpConnect,
    HttpPlain,
    Socks5,
}

impl ReplyStyle {
    async fn write_success(&self, client: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        match self {
            Self::HttpConnect => client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .context("write CONNECT success response failed"),
            Self::HttpPlain => Ok(()),
            #[cfg(any(
                all(feature = "tun", any(target_os = "linux", windows)),
                all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
            ))]
            Self::Tun(_) => Ok(()),
            Self::Socks5 => client
                .write_all(&socks5::SUCCESS_REPLY)
                .await
                .context("write SOCKS5 success reply failed"),
        }
    }

    async fn write_error(&self, client: &mut (impl AsyncWrite + Unpin)) {
        match self {
            #[cfg(any(
                all(feature = "tun", any(target_os = "linux", windows)),
                all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
            ))]
            Self::Tun(_) => {}
            Self::HttpConnect | Self::HttpPlain => {
                let _ = write_http_error(client, "502 Bad Gateway").await;
            }
            Self::Socks5 => {
                let _ = client.write_all(&socks5::GENERAL_FAILURE_REPLY).await;
            }
        }
    }
}

pub(crate) async fn handle_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<Config>,
) -> Result<()> {
    let request = match read_proxy_request(&mut client).await {
        Ok(request) => request,
        Err(err) => {
            let _ = write_http_error(&mut client, "400 Bad Request").await;
            return Err(err);
        }
    };
    let authority = request.authority().to_owned();
    let log_kind = request.log_kind();
    let reply = if request.is_connect() {
        ReplyStyle::HttpConnect
    } else {
        ReplyStyle::HttpPlain
    };
    let initial_client_bytes = request.initial_client_bytes();

    handle_tcp(
        client,
        peer_addr,
        authority,
        initial_client_bytes,
        log_kind,
        reply,
        &config,
    )
    .await
}

// All domain-aware TCP ingresses select the route exactly once, before writing payload.
async fn handle_tcp(
    client: impl AsyncRead + AsyncWrite + Unpin,
    peer_addr: SocketAddr,
    authority: String,
    initial_client_bytes: Vec<u8>,
    log_kind: &'static str,
    reply: ReplyStyle,
    config: &Config,
) -> Result<()> {
    tracing::Span::current().record("target", format_args!("tcp:{authority}"));
    let host = host_from_authority(&authority)?;
    let should_proxy = config.routing_rules.should_proxy_host(host);
    if !should_proxy {
        return handle_direct(
            client,
            peer_addr,
            authority,
            initial_client_bytes,
            log_kind,
            reply,
            DirectOptions {
                proxy: config.upstream_proxy.as_deref(),
                timeout: config.connect_timeout,
                config: Some(config),
            },
        )
        .await;
    }

    handle_gateway(
        client,
        peer_addr,
        authority,
        initial_client_bytes,
        log_kind,
        reply,
        GatewayOptions {
            config,
            attempt: None,
        },
    )
    .await
}

pub(crate) async fn handle_socks_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<Config>,
) -> Result<()> {
    let command = match read_socks5_request(&mut client).await {
        Ok(command) => command,
        Err(err) => {
            let _ = client.write_all(&socks5::GENERAL_FAILURE_REPLY).await;
            return Err(err);
        }
    };

    let request = match command {
        Socks5Command::Connect(request) => request,
        Socks5Command::UdpAssociate => {
            return handle_socks_udp_associate(client, peer_addr, config).await;
        }
    };

    handle_tcp(
        client,
        peer_addr,
        request.authority,
        Vec::new(),
        "socks5",
        ReplyStyle::Socks5,
        &config,
    )
    .await
}

/// Serves a SOCKS5 UDP ASSOCIATE session (RFC 1928 §7): a local UDP relay socket is opened
/// and its address handed back to the client, which then exchanges SOCKS5-framed UDP
/// datagrams with it for as long as `client` (the control connection) stays open. Each
/// distinct destination seen in those datagrams gets its own tunnel — through the gateway
/// when the routing rules say so, connected directly otherwise — mirroring how `/tcp:` and
/// direct connections are chosen for CONNECT requests.
async fn handle_socks_udp_associate(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<Config>,
) -> Result<()> {
    // Use the interface reached by the control connection, even for wildcard listeners.
    let mut bind_addr = client.local_addr().context("read SOCKS5 local address")?;
    bind_addr.set_port(0);
    let relay_socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(err) => {
            let _ = client.write_all(&socks5::GENERAL_FAILURE_REPLY).await;
            return Err(err).context("failed to bind local UDP relay socket");
        }
    };
    let relay_addr = relay_socket
        .local_addr()
        .context("failed to read local UDP relay socket address")?;
    let relay_socket = Arc::new(relay_socket);

    client
        .write_all(&socks5::udp_associate_reply(relay_addr))
        .await
        .context("write SOCKS5 UDP ASSOCIATE reply failed")?;

    info!(%peer_addr, relay = %relay_addr, "accepted SOCKS5 UDP ASSOCIATE");

    // Senders feeding each destination's tunnel task, keyed by "host:port". Dropping a
    // sender (when this function returns) ends its task's `recv()` loop.
    let mut targets: HashMap<String, mpsc::Sender<Vec<u8>>> = HashMap::new();
    // RFC 1928 §7: require the TCP peer IP and pin the first valid UDP source port.
    let mut client_addr: Option<SocketAddr> = None;
    let mut recv_buffer = vec![0_u8; UDP_DATAGRAM_BUFFER];
    let mut control_buffer = [0_u8; 1];

    loop {
        tokio::select! {
            // The control connection has no more requests to send; reading it here only
            // detects the client closing it, which is when RFC 1928 says the association
            // ends.
            read_result = client.read(&mut control_buffer) => {
                match read_result {
                    Ok(0) => {
                        debug!(%peer_addr, "SOCKS5 UDP ASSOCIATE control connection closed");
                        break;
                    }
                    Ok(_) => {} // Not part of the protocol; ignore.
                    Err(err) => {
                        debug!(%peer_addr, error = %err, "SOCKS5 UDP ASSOCIATE control connection error");
                        break;
                    }
                }
            }
            recv_result = timeout(UDP_IDLE_TIMEOUT, relay_socket.recv_from(&mut recv_buffer)) => {
                let Ok(recv_result) = recv_result else {
                    debug!(%peer_addr, "SOCKS5 UDP ASSOCIATE idle timeout reached");
                    break;
                };
                let (n, from) = recv_result.context("read UDP datagram from client failed")?;

                if from.ip().to_canonical() != peer_addr.ip().to_canonical()
                    || client_addr.is_some_and(|expected| expected != from)
                {
                    continue;
                }

                let (host, port, payload) = match socks5::parse_udp_datagram(&recv_buffer[..n]) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        debug!(%peer_addr, error = %err, "dropping malformed SOCKS5 UDP datagram");
                        continue;
                    }
                };

                client_addr.get_or_insert(from);
                let key = format!("{host}:{port}");
                let sender = if let Some(sender) = targets.get(&key) {
                    sender.clone()
                } else {
                    let (tx, rx) = mpsc::channel(32);
                    targets.insert(key, tx.clone());
                    tokio::spawn(run_udp_target(
                        Arc::clone(&config),
                        host,
                        port,
                        rx,
                        Arc::clone(&relay_socket),
                        from,
                    ));
                    tx
                };
                // The target task exits (and its channel closes) once it is idle for too
                // long; a send racing that shutdown is simply dropped, same as one more UDP
                // packet arriving just as the real thing would time out.
                let _ = sender.send(payload.to_vec()).await;
            }
        }
    }

    Ok(())
}

/// Builds the websocket handshake request sent to the gateway: the `Authorization` header (when
/// there are credentials) plus the caller-supplied custom headers.
pub(crate) fn build_gateway_request(
    ws_url: &str,
    authorization: Option<&str>,
    headers: &[(HeaderName, HeaderValue)],
) -> Result<Request> {
    let mut ws_request = ws_url
        .into_client_request()
        .with_context(|| format!("failed to build websocket request for {ws_url}"))?;
    if let Some(authorization) = authorization {
        let mut authorization: HeaderValue = authorization
            .parse()
            .context("failed to build authorization header")?;
        authorization.set_sensitive(true);
        ws_request
            .headers_mut()
            .insert("authorization", authorization);
    }

    for (name, value) in headers {
        ws_request.headers_mut().insert(name.clone(), value.clone());
    }

    Ok(ws_request)
}

pub(crate) fn gateway_connector(insecure: bool) -> Option<Connector> {
    insecure.then(insecure_websocket_connector)
}

/// The transport under a gateway websocket: TCP (with TLS for `wss`), or a QUIC stream when the
/// tunnel runs over HTTP/3.
pub(crate) enum GatewayStream {
    Tcp(TcpStream),
    Http3(DuplexStream),
}

pub(crate) type GatewayWebSocket = WebSocketStream<MaybeTlsStream<GatewayStream>>;

/// Names the transport a gateway websocket runs over, for the logs: `quic` when it is a stream of
/// an HTTP/3 connection, `tcp` otherwise.
fn gateway_transport(websocket: &GatewayWebSocket) -> &'static str {
    if matches!(
        websocket.get_ref(),
        MaybeTlsStream::Plain(GatewayStream::Http3(_))
    ) {
        "quic"
    } else {
        "tcp"
    }
}

impl AsyncRead for GatewayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Http3(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GatewayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Http3(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    // `TcpStream` writes several buffers at once, which rustls uses to send TLS records in one
    // go; keep that, as the websocket used to sit directly on the `TcpStream`.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Http3(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.is_write_vectored(),
            Self::Http3(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Http3(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Http3(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Performs the websocket handshake of `request`, connecting through the upstream proxy when there
/// is one. The TLS handshake of a `wss` gateway runs inside the tunnel the proxy sets up, so the
/// proxy sees only the gateway's address.
///
/// With `http3`, a `wss` gateway is tried over HTTP/3 first (QUIC cannot go through an upstream
/// proxy, so there it is skipped) and TCP is the fallback, unless HTTP/3 is the only transport.
pub(crate) async fn connect_websocket(
    request: Request,
    insecure: bool,
    http3: Http3Mode,
    upstream_proxy: Option<&UpstreamProxy>,
) -> Result<GatewayWebSocket, WsError> {
    if http3 != Http3Mode::Off
        && upstream_proxy.is_none()
        && request.uri().scheme_str() == Some("wss")
        && let Some(stream) = http3::connect(&request, insecure, http3 == Http3Mode::Only).await?
    {
        // The QUIC connection is already TLS-protected, and the handshake is done.
        let stream = MaybeTlsStream::Plain(GatewayStream::Http3(stream));
        return Ok(WebSocketStream::from_raw_socket(stream, Role::Client, None).await);
    }

    let connector = gateway_connector(insecure);
    let uri = request.uri();
    let host = uri.host().ok_or(WsError::Url(UrlError::NoHostName))?;
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("wss") {
            443
        } else {
            80
        });
    let stream = match upstream_proxy {
        Some(upstream_proxy) => upstream_proxy.connect(host, port).await,
        // The URL writes an IPv6 literal in brackets, which the resolver does not take (the
        // websocket library strips them the same way when it dials).
        None => {
            TcpStream::connect((host.trim_start_matches('[').trim_end_matches(']'), port)).await
        }
    }
    .map_err(WsError::Io)?;
    client_async_tls_with_config(request, GatewayStream::Tcp(stream), None, connector)
        .await
        .map(|(websocket, _)| websocket)
}

/// Opens the websocket tunnel to the gateway.
///
/// When the gateway refuses an access token (it restarted, or the login was revoked), the token is
/// renewed and the request is tried once more.
async fn connect_gateway(config: &Config, ws_url: &str) -> Result<GatewayWebSocket> {
    establish(config.connect_timeout, ws_url, open_gateway(config, ws_url)).await
}

async fn open_gateway(config: &Config, ws_url: &str) -> Result<GatewayWebSocket> {
    let mut renewed = false;
    loop {
        let authorization = config.auth.authorization().await?;
        let request = build_gateway_request(ws_url, authorization.as_deref(), &config.headers)?;
        match connect_websocket(
            request,
            config.insecure,
            config.http3.get(),
            config.upstream_proxy.as_deref(),
        )
        .await
        {
            Ok(websocket) => return Ok(websocket),
            Err(WsError::Http(response))
                if response.status() == StatusCode::UNAUTHORIZED
                    && !renewed
                    && config.auth.can_renew() =>
            {
                renewed = true;
                debug!("gateway rejected the access token; renewing it");
                config.auth.rejected(authorization.as_deref()).await;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to connect gateway {ws_url}"));
            }
        }
    }
}

struct GatewayOptions<'a> {
    config: &'a Config,
    attempt: Option<crate::learning::Attempt>,
}

async fn handle_gateway(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    peer_addr: SocketAddr,
    authority: String,
    initial_client_bytes: Vec<u8>,
    log_kind: &'static str,
    reply: ReplyStyle,
    options: GatewayOptions<'_>,
) -> Result<()> {
    let config = options.config;
    let ws_url = config.gateway.target_url(&authority);

    let start = Instant::now();
    debug!(%peer_addr, kind = log_kind, "gateway request");
    let websocket = match connect_gateway(config, &ws_url).await {
        Ok(websocket) => websocket,
        Err(err) => {
            reply.write_error(&mut client).await;
            return Err(err);
        }
    };

    info!(
        %peer_addr,
        kind = log_kind,
        transport = gateway_transport(&websocket),
        elapsed_ms = start.elapsed().as_millis() as u64,
        "gateway connected"
    );

    reply.write_success(&mut client).await?;

    proxy(
        client,
        websocket,
        initial_client_bytes,
        config.buffer_size,
        options.attempt,
    )
    .await
}

struct DirectOptions<'a> {
    proxy: Option<&'a UpstreamProxy>,
    timeout: Duration,
    config: Option<&'a Config>,
}

async fn establish<T>(
    limit: Duration,
    destination: &str,
    connect: impl Future<Output = Result<T>>,
) -> Result<T> {
    let start = Instant::now();
    timeout(limit, connect)
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out").into())
        })
        .with_context(|| {
            format!(
                "failed to connect {destination} elapsed_ms={}",
                start.elapsed().as_millis()
            )
        })
}

/// Serves a request that no routing rule sends to the gateway: it connects to the target itself,
/// through the upstream proxy when there is one, so that no connection leaves the machine
/// around it.
async fn handle_direct(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    peer_addr: SocketAddr,
    authority: String,
    initial_client_bytes: Vec<u8>,
    log_kind: &'static str,
    reply: ReplyStyle,
    options: DirectOptions<'_>,
) -> Result<()> {
    let start = Instant::now();
    debug!(%peer_addr, kind = log_kind,
        via_upstream_proxy = options.proxy.is_some(), "direct request");
    let mut candidate = options.config.and_then(|config| {
        if options.proxy.is_some() {
            return None;
        }
        let learning = config.learning.as_ref()?;
        let generation = config.routing_rules.auto_generation()?;
        let (host, port) = split_authority(&authority).ok()?;
        Some((
            config,
            learning,
            generation,
            crate::learning::domain(host)?,
            port,
        ))
    });
    let limit = candidate.as_ref().map_or(options.timeout, |(_, l, ..)| {
        options.timeout.min(l.timeout())
    });
    let mut resolving = false;
    let mut private = false;
    let connected = establish(limit, &format!("target {authority}"), async {
        #[cfg(not(any(
            all(feature = "tun", any(target_os = "linux", windows)),
            all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
        )))]
        let addresses: Option<Vec<SocketAddr>> = None;
        #[cfg(any(
            all(feature = "tun", any(target_os = "linux", windows)),
            all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
        ))]
        let addresses = if let Some(server) = options.config.and_then(|c| c.tun_dns.get())
            && options.proxy.is_none_or(UpstreamProxy::resolves_locally)
            && let Ok((host, port)) = split_authority(&authority)
            && host.parse::<std::net::IpAddr>().is_err()
        {
            resolving = true;
            let resolved = crate::tun::resolver::resolve(
                *server,
                host,
                port,
                matches!(reply, ReplyStyle::Tun(true)),
            )
            .await?;
            resolving = false;
            Some(resolved)
        } else {
            None
        };
        if candidate.is_some() || addresses.is_some() {
            let addresses = match addresses {
                Some(addrs) => addrs,
                None => {
                    resolving = true;
                    let resolved: Vec<_> = tokio::net::lookup_host(&authority).await?.collect();
                    if resolved.is_empty() {
                        anyhow::bail!("no addresses for target")
                    }
                    resolving = false;
                    resolved
                }
            };
            private = addresses
                .iter()
                .any(|addr| !crate::learning::public_ip(addr.ip()));
            if let Some(proxy) = options.proxy {
                let addr = addresses[0];
                return Ok(proxy.connect(&addr.ip().to_string(), addr.port()).await?);
            }
            return Ok(TcpStream::connect(addresses.as_slice()).await?);
        }
        Ok(match options.proxy {
            Some(proxy) => {
                let (host, port) = split_authority(&authority)?;
                proxy.connect(host, port).await?
            }
            None => TcpStream::connect(&authority).await?,
        })
    })
    .await;
    if private {
        candidate = None;
    }
    let mut upstream = match connected {
        Ok(upstream) => {
            if let Some((_, learning, _, domain, port)) = candidate {
                learning.record(domain, port, None, None);
            }
            upstream
        }
        Err(err) => {
            if let Some((config, learning, generation, domain, port)) = candidate
                && config.routing_rules.auto_generation() == Some(generation)
            {
                use std::io::ErrorKind;
                let (reason, retry) = match err.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
                    _ if resolving => ("dns", true),
                    Some(ErrorKind::TimedOut) => ("timeout", true),
                    Some(ErrorKind::ConnectionReset) => ("reset", true),
                    Some(ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable) => {
                        ("unreachable", true)
                    }
                    Some(ErrorKind::ConnectionRefused) => ("refused", false),
                    _ => ("other", false),
                };
                if retry && learning.fallback() {
                    info!(%peer_addr,reason,elapsed_ms=start.elapsed().as_millis() as u64,"direct connect failed, retrying via gateway");
                    let attempt = crate::learning::Attempt {
                        learning: learning.clone(),
                        domain,
                        port,
                        error: reason,
                        replied: false,
                    };
                    return handle_gateway(
                        client,
                        peer_addr,
                        authority,
                        initial_client_bytes,
                        log_kind,
                        reply,
                        GatewayOptions {
                            config,
                            attempt: Some(attempt),
                        },
                    )
                    .await;
                }
                learning.record(domain, port, Some(reason), None);
            }
            reply.write_error(&mut client).await;
            return Err(err);
        }
    };

    info!(%peer_addr, kind = log_kind,
        via_upstream_proxy = options.proxy.is_some(), elapsed_ms = start.elapsed().as_millis() as u64, "direct connected");
    reply.write_success(&mut client).await?;

    if !initial_client_bytes.is_empty() {
        upstream
            .write_all(&initial_client_bytes)
            .await
            .context("write buffered client bytes to direct upstream failed")?;
    }

    let (tx, rx_bytes) = copy_bidirectional(&mut client, &mut upstream)
        .await
        .context("direct TCP proxy failed")?;
    debug!(
        tx_bytes = tx + initial_client_bytes.len() as u64,
        rx_bytes,
        duration_ms = start.elapsed().as_millis() as u64,
        "direct closed"
    );

    Ok(())
}

/// Owns one destination's UDP traffic within a SOCKS5 UDP ASSOCIATE session: everything
/// `inbound` yields is one datagram to `host:port`, and everything that comes back is
/// wrapped as a SOCKS5 UDP response datagram and sent to `client_addr` on `relay_socket`.
/// Ends, dropping the tunnel, after `UDP_IDLE_TIMEOUT` passes with nothing in either
/// direction, or when `inbound` closes (the association ended).
async fn run_udp_target(
    config: Arc<Config>,
    host: String,
    port: u16,
    inbound: mpsc::Receiver<Vec<u8>>,
    relay_socket: Arc<UdpSocket>,
    client_addr: SocketAddr,
) {
    let authority = format!("{host}:{port}");
    let should_proxy = config.routing_rules.should_proxy_host(&host);

    let socket = &relay_socket;
    let host = &host;
    let respond = |bytes: Vec<u8>| async move {
        send_udp_datagram_to_client(socket, host, port, &bytes, client_addr).await
    };
    let result = if should_proxy {
        run_udp_target_gateway(&config, &authority, inbound, "socks5-udp", respond).await
    } else {
        run_udp_target_direct(&authority, inbound, "socks5-udp", respond).await
    };

    if let Err(err) = result {
        debug!(target = %authority, error = %format_args!("{err:#}"), "SOCKS5 UDP target session ended");
    }
}

/// Relays one destination's UDP datagrams through the gateway, over a `/udp:` tunnel
/// dedicated to it.
async fn run_udp_target_gateway<F: Future<Output = Result<()>>>(
    config: &Config,
    authority: &str,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    kind: &'static str,
    mut respond: impl FnMut(Vec<u8>) -> F,
) -> Result<()> {
    let ws_url = config.gateway.target_url_udp(authority);

    let websocket = connect_gateway(config, &ws_url).await?;
    info!(
        target = %format_args!("udp:{authority}"),
        kind,
        transport = gateway_transport(&websocket),
        "proxying UDP request"
    );
    let (mut ws_writer, mut ws_reader) = websocket.split();

    loop {
        tokio::select! {
            payload = timeout(UDP_IDLE_TIMEOUT, inbound.recv()) => {
                let Ok(payload) = payload else {
                    debug!(target = %authority, "UDP gateway tunnel idle timeout reached");
                    let _ = ws_writer.send(Message::Close(None)).await;
                    break;
                };
                let Some(payload) = payload else { break };
                ws_writer
                    .send(Message::Binary(payload.into()))
                    .await
                    .context("send udp payload to websocket failed")?;
            }
            message = timeout(UDP_IDLE_TIMEOUT, ws_reader.next()) => {
                let Ok(message) = message else {
                    debug!(target = %authority, "UDP gateway tunnel idle timeout reached");
                    let _ = ws_writer.send(Message::Close(None)).await;
                    break;
                };
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        respond(bytes.to_vec()).await?;
                    }
                    Some(Ok(Message::Text(text))) => {
                        respond(text.as_bytes().to_vec()).await?;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        ws_writer.send(Message::Pong(payload)).await.context("send websocket pong failed")?;
                    }
                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        debug!(?frame, target = %authority, "udp gateway tunnel websocket closed");
                        break;
                    }
                    Some(Err(err)) => return Err(err).context("read websocket frame failed"),
                    None => break,
                }
            }
        }
    }

    Ok(())
}

/// Relays one destination's UDP datagrams directly, without the gateway, through the
/// upstream proxy when one is configured for the token/control-plane connections. A UDP
/// upstream proxy is not something this codebase supports, so a direct UDP destination
/// always goes out from this machine's own network interface.
async fn run_udp_target_direct<F: Future<Output = Result<()>>>(
    authority: &str,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    kind: &'static str,
    mut respond: impl FnMut(Vec<u8>) -> F,
) -> Result<()> {
    info!(target = %format_args!("udp:{authority}"), kind, "direct UDP request");

    let resolved = tokio::net::lookup_host(authority)
        .await
        .with_context(|| format!("failed to resolve udp target {authority}"))?
        .next()
        .ok_or_else(|| anyhow!("udp target {authority} did not resolve"))?;
    let bind_addr = if resolved.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let upstream = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind local UDP socket for {authority}"))?;
    upstream
        .connect(resolved)
        .await
        .with_context(|| format!("failed to connect udp socket to {authority}"))?;

    let mut upstream_buffer = vec![0_u8; UDP_DATAGRAM_BUFFER];

    loop {
        tokio::select! {
            payload = timeout(UDP_IDLE_TIMEOUT, inbound.recv()) => {
                let Ok(payload) = payload else {
                    debug!(target = %authority, "direct UDP session idle timeout reached");
                    break;
                };
                let Some(payload) = payload else { break };
                upstream.send(&payload).await.context("send udp payload to direct upstream failed")?;
            }
            read_result = timeout(UDP_IDLE_TIMEOUT, upstream.recv(&mut upstream_buffer)) => {
                let Ok(read_result) = read_result else {
                    debug!(target = %authority, "direct UDP session idle timeout reached");
                    break;
                };
                let n = read_result.context("read udp datagram from direct upstream failed")?;
                respond(upstream_buffer[..n].to_vec()).await?;
            }
        }
    }

    Ok(())
}

/// Wraps `payload` as a SOCKS5 UDP response datagram claiming to be from `host:port` and
/// sends it to the SOCKS5 client's address on the local relay socket.
async fn send_udp_datagram_to_client(
    relay_socket: &UdpSocket,
    host: &str,
    port: u16,
    payload: &[u8],
    client_addr: SocketAddr,
) -> Result<()> {
    let datagram = socks5::build_udp_datagram(host, port, payload);
    relay_socket
        .send_to(&datagram, client_addr)
        .await
        .context("send udp datagram to client failed")?;
    Ok(())
}

async fn write_http_error(client: &mut (impl AsyncWrite + Unpin), status: &str) -> Result<()> {
    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    client
        .write_all(response.as_bytes())
        .await
        .context("write HTTP error response failed")
}

async fn proxy(
    client: impl AsyncRead + AsyncWrite + Unpin,
    websocket: GatewayWebSocket,
    initial_client_bytes: Vec<u8>,
    buffer_size: usize,
    mut attempt: Option<crate::learning::Attempt>,
) -> Result<()> {
    let (mut ws_writer, mut ws_reader) = websocket.split();
    let start = Instant::now();
    let mut tx_bytes = initial_client_bytes.len() as u64;
    let mut rx_bytes = 0u64;
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let mut client_buffer = vec![0_u8; buffer_size];

    if !initial_client_bytes.is_empty() {
        ws_writer
            .send(Message::Binary(initial_client_bytes.into()))
            .await
            .context("send buffered client bytes to websocket failed")?;
    }

    loop {
        tokio::select! {
            read_result = client_reader.read(&mut client_buffer) => {
                let n = read_result.context("read client failed")?;
                if n == 0 {
                    let _ = ws_writer.send(Message::Close(None)).await;
                    break;
                }

                ws_writer
                    .send(Message::Binary(client_buffer[..n].to_vec().into()))
                    .await
                    .context("send client bytes to websocket failed")?;
                tx_bytes += n as u64;
            }
            message = ws_reader.next() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if !bytes.is_empty() && let Some(mut a)=attempt.take(){a.reply();}
                        client_writer.write_all(&bytes).await.context("write websocket binary frame to client failed")?;
                        rx_bytes += bytes.len() as u64;
                    }
                    Some(Ok(Message::Text(text))) => {
                        if !text.is_empty() && let Some(mut a)=attempt.take(){a.reply();}
                        client_writer.write_all(text.as_bytes()).await.context("write websocket text frame to client failed")?;
                        rx_bytes += text.len() as u64;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        ws_writer.send(Message::Pong(payload)).await.context("send websocket pong failed")?;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        debug!(?frame, "websocket closed");
                        client_writer.shutdown().await.context("shutdown client writer failed")?;
                        break;
                    }
                    Some(Err(err)) => return Err(err).context("read websocket frame failed"),
                    None => {
                        client_writer.shutdown().await.context("shutdown client writer failed")?;
                        break;
                    }
                }
            }
        }
    }

    debug!(
        tx_bytes,
        rx_bytes,
        duration_ms = start.elapsed().as_millis() as u64,
        "gateway closed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

    /// Returns the end of a client connection that `handle_direct` serves, and the client's end.
    async fn client_connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (served, _) = listener.accept().await.unwrap();
        (served, client)
    }

    /// Accepts one connection, reads a `\r\n\r\n`-terminated header or, without one, four bytes
    /// and echoes back four bytes. Returns what it received first.
    async fn echo_once(mut stream: TcpStream, expect_connect: bool) -> String {
        let mut received = Vec::new();
        let mut byte = [0_u8; 1];
        if expect_connect {
            while !received.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                received.push(byte[0]);
            }
            stream.write_all(CONNECTED).await.unwrap();
        }
        let mut payload = [0_u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        String::from_utf8(received).unwrap()
    }

    /// A gateway URL with an IPv6 literal (`ws://[::1]:port`) has to be dialed without the brackets.
    #[tokio::test]
    async fn connects_to_an_ipv6_literal_gateway_directly() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return; // no IPv6 loopback on this host
        };
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.is_ok() });
        let request = build_gateway_request(&format!("ws://[::1]:{port}/"), None, &[]).unwrap();

        // The peer is not a websocket server, so the handshake fails; what matters is that the
        // TCP connection was made at all.
        let _ = connect_websocket(request, false, Http3Mode::Off, None).await;

        let accepted = timeout(Duration::from_secs(2), accept).await;
        assert!(
            matches!(accepted, Ok(Ok(true))),
            "no connection reached [::1]:{port}"
        );
    }

    #[tokio::test]
    async fn stalled_proxy_handshake_times_out_and_replies_502() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy =
            UpstreamProxy::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (served, mut client) = client_connection().await;
        let handler = handle_direct(
            served,
            client.local_addr().unwrap(),
            "target.invalid:443".into(),
            vec![],
            "connect",
            ReplyStyle::HttpConnect,
            DirectOptions {
                config: None,
                proxy: Some(&proxy),
                timeout: Duration::from_millis(50),
            },
        );
        let err = timeout(Duration::from_secs(2), handler)
            .await
            .unwrap()
            .unwrap_err();
        assert!(format!("{err:#}").contains("connection timed out"));
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"));
    }

    #[tokio::test]
    async fn direct_requests_go_through_the_upstream_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy =
            UpstreamProxy::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let fake_proxy = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            echo_once(stream, true).await
        });
        let (served, mut client) = client_connection().await;
        let peer_addr = client.local_addr().unwrap();
        let handler = tokio::spawn(async move {
            handle_direct(
                served,
                peer_addr,
                // Does not resolve: it can only be reached through the proxy.
                "target.invalid:9000".to_owned(),
                Vec::new(),
                "test",
                ReplyStyle::HttpConnect,
                DirectOptions {
                    config: None,
                    proxy: Some(&proxy),
                    timeout: Duration::from_secs(10),
                },
            )
            .await
        });

        let mut reply = vec![0_u8; CONNECTED.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, CONNECTED);
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0_u8; 4];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);

        assert!(
            fake_proxy
                .await
                .unwrap()
                .starts_with("CONNECT target.invalid:9000 HTTP/1.1\r\n")
        );
        handler.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn direct_requests_fail_with_502_when_the_upstream_proxy_is_unusable() {
        let dead = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let proxy = UpstreamProxy::parse(&format!("socks5h://user:secret@{dead}")).unwrap();
        let (served, mut client) = client_connection().await;
        let peer_addr = client.local_addr().unwrap();

        let err = handle_direct(
            served,
            peer_addr,
            "example.com:443".to_owned(),
            Vec::new(),
            "test",
            ReplyStyle::HttpConnect,
            DirectOptions {
                config: None,
                proxy: Some(&proxy),
                timeout: Duration::from_secs(10),
            },
        )
        .await
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains(&format!("socks5h://{dead}")), "{message}");
        assert!(!message.contains("secret"), "{message}");
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    }

    #[tokio::test]
    async fn direct_requests_connect_to_the_target_without_an_upstream_proxy() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = target.local_addr().unwrap().to_string();
        let fake_target = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            echo_once(stream, false).await
        });
        let (served, mut client) = client_connection().await;
        let peer_addr = client.local_addr().unwrap();
        let handler = tokio::spawn(async move {
            handle_direct(
                served,
                peer_addr,
                authority,
                Vec::new(),
                "test",
                ReplyStyle::HttpConnect,
                DirectOptions {
                    config: None,
                    proxy: None,
                    timeout: Duration::from_secs(10),
                },
            )
            .await
        });

        let mut reply = vec![0_u8; CONNECTED.len()];
        client.read_exact(&mut reply).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0_u8; 4];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);

        fake_target.await.unwrap();
        handler.await.unwrap().unwrap();
    }
}
