# ws2tcp-local-core

Core Rust library for `ws2tcp-local`.

This crate contains the proxy service, settings resolution, routing rules,
gateway handling, TLS setup, and TCP/WebSocket tunnel implementation used by the
CLI, FFI, and GUI frontends.

## Usage

```rust
use ws2tcp_local_core::{Settings, SettingsOverrides, run_proxy};

# async fn example() -> anyhow::Result<()> {
let settings = Settings::resolve(SettingsOverrides {
    gateway: Some("wss://example.com".to_owned()),
    ..SettingsOverrides::default()
})?;

run_proxy(settings, async {}).await?;
# Ok(())
# }
```

`run_proxy` first checks the gateway (a websocket handshake on the gateway root,
answered by `ws2tcp-router`'s health check) before loading routing rules or
binding any port. When the check fails, the returned `anyhow::Error` wraps a
`GatewayCheckError`:

```rust
# async fn example(settings: ws2tcp_local_core::Settings) -> anyhow::Result<()> {
use ws2tcp_local_core::{GatewayCheckError, run_proxy};

if let Err(err) = run_proxy(settings, async {}).await {
    match err.downcast_ref::<GatewayCheckError>() {
        Some(GatewayCheckError::Unauthorized { .. }) => eprintln!("wrong credentials: {err}"),
        Some(GatewayCheckError::Failed(_)) => eprintln!("gateway unusable: {err}"),
        None => return Err(err),
    }
}
# Ok(())
# }
```

## Optional TUN support

Enable the Cargo feature `tun` for Linux or Windows. It is disabled by default.
The CLI and other callers can share `run_proxy_with_tun`, which accepts the same
shutdown and update channels as `run_proxy_with_updates`. Keep the shutdown
sender while running, signal it to stop, and await the task before restarting.
Linux needs read/write access to `/dev/net/tun` and `CAP_NET_ADMIN`. Windows
needs Administrator privileges and a matching `wintun.dll` beside the host executable.

`TunConfig::default()` enables HTTP, DNS interception and Fake-IP alongside the
dual-stack adapter. Port 53 interception uses system DNS detected at startup.
The standalone `run_dns_forwarder` also works without
the TUN feature.

```rust
use ws2tcp_local_core::{ProxyMode, Settings, SettingsOverrides, TunConfig, run_proxy_with_tun};

let settings = Settings::resolve_with_default_mode(
    SettingsOverrides::default(), ProxyMode::Global,
)?;
let config = TunConfig { enable_http: false, ..Default::default() };
let (_mode_tx, mode_rx) = tokio::sync::mpsc::unbounded_channel();
let (_http3_tx, http3_rx) = tokio::sync::mpsc::unbounded_channel();
let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
let task = tokio::spawn(run_proxy_with_tun(
    settings, config, async { let _ = stop_rx.await; }, mode_rx, http3_rx,
));

// On shutdown
let _ = stop_tx.send(());
task.await??;
```

## DNS and fallback learning

TUN assigns Fake-IP leases before choosing a route. New TCP and UDP flows follow the current rules.
Direct flows resolve through the saved DNS server. Localhost and transport hosts bypass synthesis.

With `proxy_mode = "auto"`, set `enabled = true` under `[learning]` in TOML to enable one gateway retry
on eligible direct TCP setup failures. This may send unresolved names to the gateway. Only returned
payload counts as success. Clone `settings.learning` before starting the service and call
`Learning::report` on a blocking thread with `list`, `stats`, `export` or `clear`. Observations are
saved in `learned-domains.json` beside the config by default. Exported rules require manual review.

## Gateway authentication

The client authenticates to the gateway with exactly one method at a time, chosen with
`Settings::auth_mode`. The default is `Token`. `Basic` (a health check, then Basic Auth on every
connection) is kept only for compatibility with gateways that have no token authentication; it
logs a warning on startup and is to be phased out. Without credentials authentication is not
enabled: nothing is sent at startup, in either mode, and the proxy starts right away.

At startup:

```mermaid
flowchart TD
    S["run_proxy starts"] --> C{"Credentials configured?"}
    C -- no --> N["GatewayAuth::None<br/>nothing is sent, the proxy starts right away"]
    C -- yes --> M{"Settings::auth_mode"}
    M -- "Token (default)" --> L["POST /auth/token with Basic Auth<br/>no health check: the login is the check"]
    L -- "200" --> T["GatewayAuth::Token<br/>Bearer access token, renewed as needed"]
    L -- "401" --> E1["Startup fails:<br/>GatewayCheckError::Unauthorized"]
    L -- "404, 403, connection closed, anything else" --> E4["Startup fails:<br/>GatewayCheckError::LoginFailed"]
    M -- "Basic (compatibility only)" --> H["Health check with the Basic Auth credentials"]
    H -- "passes" --> B["GatewayAuth::Basic<br/>Basic Auth on every tunnel<br/>a warning says it will be phased out"]
    H -- "401" --> E1
    H -- "unreachable, not a ws2tcp-router, ..." --> E2["Startup fails:<br/>GatewayCheckError::Failed"]
```

In token mode there is no fallback to Basic Auth. A background task renews the access token on
its own once 80% of its lifetime is used, so that neither the application nor the tunnels have to
wait for it. It ends with the session, never asks more often than once a second, and after a
failure tries again after 5 seconds, doubling up to 5 minutes:

```mermaid
flowchart TD
    A["Wait until 80% of the access token's lifetime is used"] --> B{"Renewed meanwhile,<br/>for example by a tunnel?"}
    B -- yes --> A
    B -- no --> C["POST /auth/refresh,<br/>or log in again when the refresh token is refused or expired"]
    C -- ok --> A
    C -- error --> D["Warn, wait 5 s, doubling up to 5 min"]
    D --> A
```

Every tunnel still checks the token when it opens (`GatewayAuth::authorization`), as a safety
net for a renewal that failed or has not happened yet. It renews first when the token is due,
and concurrent tunnels wait for one renewal, because a refresh token can be used only once:

```mermaid
flowchart TD
    A["Tunnel request"] --> B{"Access token due?"}
    B -- no --> U["Authorization: Bearer access token"]
    B -- yes --> C{"Refresh token still valid?"}
    C -- yes --> D["POST /auth/refresh"]
    C -- no --> L["POST /auth/token with Basic Auth"]
    D -- "200" --> U
    D -- "401" --> L
    D -- "other error" --> K{"Access token still valid?"}
    L -- "200" --> U
    L -- "error" --> K
    K -- yes --> R["Use it, try to renew again in 5 s"]
    R --> U
    K -- no --> X["The tunnel request fails"]
    U --> W["WebSocket handshake with the gateway"]
    W -- "101" --> OK["Tunnel open"]
    W -- "401, first time" --> M["Mark the token as rejected"]
    M --> A
```

Tokens are never logged, and the `Authorization` header values are marked sensitive.

## Upstream proxy

`Settings::upstream_proxy` makes all outgoing connections go through a proxy server: to the gateway
(the tunnels, the health check and the token requests), the requests that a routing rule sends
direct, and the downloads of the rule lists. Parse it with `UpstreamProxy::parse`, which accepts
`http://` (an HTTP proxy, used with `CONNECT`), `socks5h://` (the proxy resolves hostnames) and
`socks5://` (hostnames are resolved locally) URLs with optional `user:pass@` credentials. The proxy
environment variables are ignored while it is set. Logs and errors show the proxy's address and
never its credentials.

## License

MIT. See [`LICENSE`](LICENSE).
