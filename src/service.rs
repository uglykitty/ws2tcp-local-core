use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};

use anyhow::{Result, anyhow};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{Instrument, info, warn};

pub(crate) fn request_span() -> tracing::Span {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    tracing::warn_span!(
        "request",
        request_id = NEXT_ID.fetch_add(1, Ordering::Relaxed),
        target = tracing::field::Empty
    )
}

use crate::{
    auth::remote_basic_auth,
    gateway::Gateway,
    gateway_check::check_gateway,
    http3::Mode as Http3Mode,
    routing_rules::RoutingRules,
    session::GatewayAuth,
    settings::{AuthMode, Settings},
    tunnel::{Config, handle_client, handle_socks_client},
};

pub async fn run_proxy(settings: Settings, shutdown: impl Future<Output = ()>) -> Result<()> {
    let (_mode_updates_tx, mode_updates_rx) = mpsc::unbounded_channel();
    run_proxy_with_mode_updates(settings, shutdown, mode_updates_rx).await
}

pub async fn run_proxy_with_mode_updates(
    settings: Settings,
    shutdown: impl Future<Output = ()>,
    mode_updates: mpsc::UnboundedReceiver<crate::ProxyMode>,
) -> Result<()> {
    let (_http3_updates_tx, http3_updates_rx) = mpsc::unbounded_channel();
    run_proxy_with_updates(settings, shutdown, mode_updates, http3_updates_rx).await
}

/// Like [`run_proxy_with_mode_updates`], and the HTTP/3 mode can be changed while the proxy
/// runs too. An update that the gateway or the upstream proxy rules out is logged and ignored;
/// check it first with [`http3_unusable_for`].
pub async fn run_proxy_with_updates(
    settings: Settings,
    shutdown: impl Future<Output = ()>,
    mode_updates: mpsc::UnboundedReceiver<crate::ProxyMode>,
    http3_updates: mpsc::UnboundedReceiver<Http3Mode>,
) -> Result<()> {
    run_with_ingress(
        settings,
        shutdown,
        mode_updates,
        http3_updates,
        true,
        |_| std::future::pending(),
    )
    .await
}

pub use crate::tunnel::{GatewayForwarder, TunTarget};

/// Run an additional in-process ingress with the same authenticated gateway.
/// It starts after the listeners bind and is dropped when the service stops.
pub async fn run_with_ingress<F: Future<Output = Result<()>>>(
    settings: Settings,
    shutdown: impl Future<Output = ()>,
    mut mode_updates: mpsc::UnboundedReceiver<crate::ProxyMode>,
    mut http3_updates: mpsc::UnboundedReceiver<Http3Mode>,
    enable_http: bool,
    ingress: impl FnOnce(GatewayForwarder) -> F,
) -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Fail fast, before fetching routing rules or binding any port, when the gateway cannot be
    // used with the credentials (most importantly, when they are wrong). Token mode does that with
    // the login, basic mode with a health check.
    let gateway = Gateway::parse(&settings.gateway)?;
    let upstream_proxy = settings.upstream_proxy.map(Arc::new);
    if let Some(upstream_proxy) = &upstream_proxy {
        info!(upstream_proxy = %upstream_proxy, "all outgoing connections go through an upstream proxy");
    }
    let http3 = match settings.http3 {
        Http3Mode::Off => Http3Mode::Off,
        Http3Mode::Preferred => match http3_unusable(&gateway, upstream_proxy.is_some()) {
            Some(reason) => {
                warn!("HTTP/3 is ignored because {reason}");
                Http3Mode::Off
            }
            None => Http3Mode::Preferred,
        },
        Http3Mode::Only => {
            // Nothing to fall back to: an unusable setup is an error, not a warning.
            if let Some(reason) = http3_unusable(&gateway, upstream_proxy.is_some()) {
                return Err(anyhow!("HTTP/3 only cannot be used: {reason}"));
            }
            Http3Mode::Only
        }
    };
    let auth = match (settings.auth_mode, remote_basic_auth(settings.basic_auth)?) {
        // Authentication is not enabled: there is nothing to log in with, or to check credentials
        // against, so nothing is sent at startup.
        (_, None) => GatewayAuth::None,
        // No health check: the token login is the check.
        (AuthMode::Basic, Some(value)) if settings.proxy_mode == crate::ProxyMode::Direct => {
            GatewayAuth::Basic(value)
        }
        (AuthMode::Token, Some(value)) if settings.proxy_mode == crate::ProxyMode::Direct => {
            GatewayAuth::deferred_login(
                &gateway,
                &value,
                settings.insecure,
                upstream_proxy.as_deref(),
                &settings.headers,
            )?
        }
        (AuthMode::Token, Some(basic_auth)) => {
            GatewayAuth::login(
                &gateway,
                basic_auth,
                settings.insecure,
                upstream_proxy.as_deref(),
                &settings.headers,
            )
            .await?
        }
        (AuthMode::Basic, Some(basic_auth)) => {
            check_gateway(
                &gateway,
                Some(&basic_auth),
                settings.insecure,
                http3,
                upstream_proxy.as_deref(),
                &settings.headers,
            )
            .await?;
            info!(gateway = %gateway.base(), "gateway health check passed");
            warn!(
                "Basic Auth mode is kept for compatibility and will be phased out; use the \
                 token auth mode, which needs a ws2tcp-router with token authentication"
            );
            GatewayAuth::Basic(basic_auth)
        }
    };
    info!(gateway = %gateway.base(), auth = auth.describe(), "gateway authentication configured");
    let headers = settings.headers;

    let routing_rules = RoutingRules::load(
        settings.proxy_mode,
        settings.custom_domain_rules.as_deref(),
        &settings.gfwlist_urls,
        settings.rule_refresh_interval,
        upstream_proxy.as_deref(),
    )
    .await?;

    let config = Arc::new(Config {
        gateway,
        auth,
        #[cfg(any(
            all(feature = "tun", any(target_os = "linux", windows)),
            all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
        ))]
        fake_ip_family: settings.fake_ip_family,
        #[cfg(any(
            all(feature = "tun", any(target_os = "linux", windows)),
            all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
        ))]
        tun_dns: Default::default(),
        learning: settings.learning,
        connect_timeout: settings.connect_timeout,
        buffer_size: settings.buffer_size,
        routing_rules,
        insecure: settings.insecure,
        http3: crate::http3::Switch::new(http3),
        upstream_proxy,
        headers,
    });
    let dynamic_routing_rules = config.routing_rules.clone();
    let auth = config.auth.clone();
    tokio::spawn(async move {
        while let Some(mode) = mode_updates.recv().await {
            dynamic_routing_rules.set_mode(mode);
            auth.set_background_renewal(mode != crate::ProxyMode::Direct);
        }
    });
    let http3_switch = config.http3.clone();
    let usable = http3_unusable(&config.gateway, config.upstream_proxy.is_some());
    tokio::spawn(async move {
        while let Some(mode) = http3_updates.recv().await {
            match usable {
                Some(reason) if mode != Http3Mode::Off => {
                    warn!("HTTP/3 stays off because {reason}");
                }
                _ => {
                    http3_switch.set(mode);
                    info!(http3 = ?mode, "HTTP/3 mode changed");
                }
            }
        }
    });
    let listener = if enable_http {
        Some(
            TcpListener::bind(settings.listen)
                .await
                .map_err(|err| anyhow!("failed to bind {}: {err}", settings.listen))?,
        )
    } else {
        None
    };
    let listen_addr = listener
        .as_ref()
        .map(|l| l.local_addr().unwrap_or(settings.listen).to_string())
        .unwrap_or_else(|| "disabled".into());

    let socks_listener = match settings.socks_listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|err| anyhow!("failed to bind SOCKS5 listener {addr}: {err}"))?,
        ),
        None => None,
    };
    let socks_listen_addr = socks_listener.as_ref().map(|listener| {
        listener
            .local_addr()
            .unwrap_or_else(|_| settings.socks_listen.unwrap())
    });

    info!(
        listen = %listen_addr,
        socks_listen = %socks_listen_addr.map(|addr| addr.to_string()).unwrap_or_else(|| "disabled".to_owned()),
        gateway = %config.gateway.base(),
        insecure = config.insecure,
        http3 = ?config.http3.get(),
        rule_refresh_interval_secs = settings.rule_refresh_interval.as_secs(),
        routing_rules = %config.routing_rules,
        routing_rules_detail = %config.routing_rules.describe(),
        "listening"
    );
    if config.insecure {
        warn!(
            "remote gateway TLS server certificate verification is disabled because insecure mode is enabled"
        );
    }

    let mut ingress = std::pin::pin!(ingress(GatewayForwarder(config.clone())));
    let mut shutdown = pin_shutdown(shutdown);

    loop {
        tokio::select! {
            result = &mut ingress => return result,
            accept_result = accept_optional(&listener), if listener.is_some() => {
                let (stream, peer_addr) = accept_result
                    .map_err(|err| anyhow!("accept failed: {err}"))?;
                let config = Arc::clone(&config);

                tokio::spawn(async move {
                    if let Err(err) = handle_client(stream, peer_addr, config).await {
                        warn!(%peer_addr, error = %format_args!("{err:#}"), "connection closed with error");
                    }
                }.instrument(request_span()));
            }
            accept_result = accept_optional(&socks_listener), if socks_listener.is_some() => {
                let (stream, peer_addr) = accept_result
                    .map_err(|err| anyhow!("SOCKS5 accept failed: {err}"))?;
                let config = Arc::clone(&config);

                tokio::spawn(async move {
                    if let Err(err) = handle_socks_client(stream, peer_addr, config).await {
                        warn!(%peer_addr, error = %format_args!("{err:#}"), "SOCKS5 connection closed with error");
                    }
                }.instrument(request_span()));
            }
            _ = &mut shutdown => {
                info!("shutdown requested");
                return Ok(());
            }
        }
    }
}

async fn accept_optional(
    listener: &Option<TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    listener
        .as_ref()
        .expect("accept_optional is only polled when the listener is Some")
        .accept()
        .await
}

fn pin_shutdown<F>(shutdown: F) -> Pin<Box<F>>
where
    F: Future<Output = ()>,
{
    Box::pin(shutdown)
}

/// The HTTP/3 mode that `settings` start the proxy with: `Preferred` becomes `Off` where HTTP/3
/// cannot be used. `Only` stays, and the proxy refuses to start with it.
pub fn http3_mode(settings: &Settings) -> Http3Mode {
    match settings.http3 {
        Http3Mode::Preferred
            if http3_unusable_for(&settings.gateway, settings.upstream_proxy.is_some())
                .is_some() =>
        {
            Http3Mode::Off
        }
        mode => mode,
    }
}

/// Why HTTP/3 cannot be used with this gateway URL and upstream proxy setting, if it cannot.
pub fn http3_unusable_for(gateway: &str, has_upstream_proxy: bool) -> Option<&'static str> {
    Gateway::parse(gateway)
        .ok()
        .and_then(|gateway| http3_unusable(&gateway, has_upstream_proxy))
}

/// Why `--http3` cannot apply, if it cannot: QUIC needs a `wss` gateway and a direct path to it.
fn http3_unusable(gateway: &Gateway, has_upstream_proxy: bool) -> Option<&'static str> {
    if !gateway.base().starts_with("wss://") {
        Some("the gateway is not a wss:// URL")
    } else if has_upstream_proxy {
        Some("an upstream proxy is configured, and QUIC cannot pass through one")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::SettingsOverrides;

    use super::*;

    async fn run_with(gateway: &str, upstream_proxy: Option<&str>) -> Result<()> {
        let settings = Settings::resolve(SettingsOverrides {
            gateway: Some(gateway.to_owned()),
            http3: Some(Http3Mode::Only),
            upstream_proxy: upstream_proxy.map(str::to_owned),
            ..Default::default()
        })?;
        run_proxy(settings, std::future::pending()).await
    }

    #[tokio::test]
    async fn direct_starts_without_contacting_gateway() {
        for auth_mode in [AuthMode::Token, AuthMode::Basic] {
            let settings = Settings::resolve(SettingsOverrides {
                listen: Some("127.0.0.1:0".parse().unwrap()),
                gateway: Some("ws://127.0.0.1:1".into()),
                basic_auth: Some("alice:password".into()),
                auth_mode: Some(auth_mode),
                proxy_mode: Some(crate::ProxyMode::Direct),
                ..Default::default()
            })
            .unwrap();
            run_proxy(settings, std::future::ready(())).await.unwrap();
        }
    }

    #[tokio::test]
    async fn http3_only_is_refused_where_http3_cannot_work() {
        let err = run_with("ws://127.0.0.1:1", None).await.unwrap_err();
        assert!(format!("{err:#}").contains("HTTP/3 only"), "{err:#}");
        assert!(format!("{err:#}").contains("wss://"), "{err:#}");

        let err = run_with("wss://example.com", Some("socks5h://127.0.0.1:1"))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("upstream proxy"), "{err:#}");
    }
}
