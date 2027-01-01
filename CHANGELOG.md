# Changelog

## 0.15.1 - 2027-01-02

- Expose `LearningOptions` and its `open` method so embedded clients can use the same learning settings and reports as the CLI.

## 0.15.0 - 2027-01-01

### Changed

- TUN now issues Fake-IP addresses for both direct and proxied domains. Routing moves to TCP and UDP flow creation, so cached leases follow mode changes. Direct flows resolve through the pre-TUN DNS server. Localhost and transport endpoints are exempt.
- Clear client DNS caches after upgrading. The Fake-IP family setting now applies to all synthesized domains.

### Added

- Opt in with `[learning]` and `enabled = true` in auto mode. HTTP, SOCKS5 and TUN TCP connections can fall back once to the gateway if direct setup fails, before any payload is sent.
- Only a nonempty gateway reply counts as success. Observations are stored locally. Unresolved names may be disclosed to the gateway when fallback is enabled.
- Library users constructing `Settings` directly should initialize the new `learning` field to `None` to retain the default. Use `Learning::report` to inspect observations.

## 0.14.0 - 2027-01-01

### Added

- Use `proxy_mode = "direct"` to keep local listeners available without contacting the gateway at startup. New connections bypass the gateway and retain any configured TCP upstream proxy.
- Set `connect_timeout_secs` to limit connection setup, including proxy and gateway handshakes. The default is 10 seconds. Established connections have no new idle limit.
- HTTP and SOCKS5 TCP logs include request IDs, destinations and setup times. Debug logs report byte counts on normal closure.

### Changed

- TUN drops full capture routes in direct mode and handles cached Fake-IP destinations directly.
- Use AWS-LC for rustls and Tokio's I/O-safe registration contract for Linux TUN devices.

### Migration

- Handle `ProxyMode::Direct` in exhaustive matches. Add `connect_timeout` to explicit `Settings` initializers and `connect_timeout_secs` to `SettingsOverrides` initializers. Tokio 1.53.3 or newer is required.

## 0.13.0 - 2026-12-31

### Added

- **`FakeIpFamily` (`Settings::fake_ip_family`, `SettingsOverrides::fake_ip_family`, TOML
  `fake_ip_family` with the legacy alias `dns_family`) selects which address families are
  synthesized for proxied names:** `dual` (the default), `ipv4` or `ipv6`. For proxied
  domains, `ipv4` returns an empty NOERROR answer to AAAA queries and `ipv6` does the same
  for A queries, without allocating a lease for the blocked family. Direct DNS queries
  always pass through unchanged. Code that builds `Settings` or `SettingsOverrides` by
  hand has to set the new fields (`FakeIpFamily::Dual` / `None`).

### Fixed

- **A closed TUN TCP or UDP receive stream now fails the TUN service** (`TUN <protocol>
  receive stream closed at round <n>`) instead of disabling that `select!` branch and
  silently stalling the TUN loop. Buffered UDP datagrams are still delivered first.
- **UDP reception stays alive after malformed packets.** The packet stack is now
  `ws2tcp-netstack` 0.3.0 (renamed from `netstack-smoltcp` 0.2.5).

### Changed

- TUN I/O waits, select rounds, flow activity and UDP queue pressure are logged at TRACE
  level (only when TRACE is enabled; the operations are awaited directly so the tracing
  timers cannot mask missed wakeups).

## 0.12.0 - 2026-12-27

- Add dual-stack TUN with rule-aware DNS, live mode switching and an optional Apple packet flow interface.
- Limit Linux and Windows auto capture to Fake-IP pools so real addresses follow system routes.

## 0.11.1 - 2026-12-26

### Fixed

- SOCKS5 UDP ASSOCIATE now binds and advertises the interface used by the TCP
  connection so LAN clients can reach the relay. Only the TCP peer's IP and
  the source port of its first valid UDP datagram are accepted.

## 0.11.0 - 2026-10-29

### Changed

- **The gateway has a default, `DEFAULT_GATEWAY` (`wss://wangguofang.net/tunnel`).**
  `Settings::resolve` uses it when neither `SettingsOverrides::gateway` nor `gateway` in the
  config file is set, instead of failing with "--gateway is required".

## 0.10.0 - 2026-10-12

### Changed

- **The gfwlist sources are a setting, `Settings::gfwlist_urls`, tried in order until one
  works.** It comes from `SettingsOverrides::gfwlist_urls` or `gfwlist_urls` in the config file,
  and otherwise is `DEFAULT_GFWLIST_URLS`, the former built-in URLs. A given list replaces the
  default one: the built-in URLs are not tried after it. An empty list, or one of only blank
  entries, means the default list. Code that builds `Settings` or `SettingsOverrides` field by
  field has to set the new field.
- The primary built-in URL is
  `https://wangguofang.net/raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt`, without
  `refs/heads`.

### Added

- **`resolve_gfwlist_urls`** trims the entries, fills in `DEFAULT_GFWLIST_URLS` and refuses
  anything but `http://` and `https://` URLs, for frontends that build `Settings` themselves.

## 0.9.0 - 2026-10-10

### Changed

- **`Settings::http3` is an `Http3Mode` (`Off`, `Preferred`, `Only`), and `Settings::http3_only`
  is gone.** `Preferred` is the former `http3: true`, and `Only` the former `http3_only: true`,
  so the combination of `http3_only` without `http3` can no longer be built. `Http3Mode` is
  `Default` (`Off`), and deserializes from `"off"`, `"on"`, `"only"`, and from a boolean.
- `run_proxy` refuses `Only` with a `ws://` gateway or an upstream proxy with "HTTP/3 only cannot
  be used: ...".

## 0.8.0 - 2026-10-10

### Changed

- **`http3` in a config file is `"off"`, `"on"` or `"only"`.** `true` and `false` still work, as
  `"on"` and `"off"`. `http3_only = true` is refused with an error that points to `http3 =
  "only"`; `http3_only = false` is still accepted.
- **`SettingsOverrides::http3` is an `Option<Http3Mode>`, and `SettingsOverrides::http3_only` is
  gone.** `Some(Http3Mode::Off)` now overrides an `http3` from the file, which the former `bool`
  could not. `Settings` itself is unchanged: `http3` and `http3_only` are still its fields.
- `Http3Mode` can be deserialized (`"off"`, `"on"`, `"only"`).

## 0.7.0 - 2026-10-10

### Added

- **`run_proxy_with_updates`** is `run_proxy_with_mode_updates` with a second channel of
  `Http3Mode` updates, so the HTTP/3 mode can change while the proxy runs. The new mode applies
  to tunnels opened afterwards. An update to `Preferred` or `Only` is ignored, with a warning,
  when the gateway is not a `wss://` URL or an upstream proxy is set.
- **`Http3Mode`** (`Off`, `Preferred`, `Only`), **`http3_mode(&Settings)`**, which is the mode a
  proxy starts with, and **`http3_unusable_for(gateway, has_upstream_proxy)`**, which says why
  HTTP/3 cannot be used.

## 0.6.0 - 2026-10-10

### Added

- **`Settings::http3_only`** (`http3_only` in the config file, `SettingsOverrides::http3_only`)
  opens tunnels over HTTP/3 only: when it fails, the tunnel fails, with no HTTP/1.1 fallback and
  no TCP period. `run_proxy` refuses to start with it when the gateway is not a `wss://` URL or
  an upstream proxy is set. It implies `http3`.
- **`http3_snapshot()`** returns an `Http3Snapshot` of the cached QUIC connections (addresses,
  state, RTT, congestion window, lost packets, UDP bytes, open tunnels) and the remaining TCP
  fallback period, for display. `Http3Snapshot` and `Http3ConnInfo` are serializable.

### Changed

- `Settings` has a new public field, `http3_only`; code that builds it by hand must set it.

## 0.5.1 - 2026-10-10

### Added

- **`reset_sessions()` drops the cached HTTP/3 connection to the gateway.** All tunnels share
  one QUIC connection, so the gateway is only resolved again once that connection closes. After
  `reset_sessions()` (which also ends the TCP fallback period) the next tunnel resolves the
  gateway and dials a new QUIC connection. Tunnels that are already running keep their streams.

## 0.5.0 - 2026-10-08

### Added

- **Gateway tunnels can run over HTTP/3** (`Settings::http3`, `http3 = true` in the config
  file): WebSocket over QUIC per RFC 9220, an extended CONNECT request on a QUIC stream. All
  tunnels share one QUIC connection to the gateway. When HTTP/3 cannot be used (UDP is blocked,
  the gateway does not support RFC 9220) tunnels fall back to HTTP/1.1 over TCP, and stay on
  it for 60 seconds before HTTP/3 is tried again. Only for `wss://` gateways, and ignored with an
  upstream proxy, which cannot carry QUIC. The token endpoints (`/auth/*`) still use HTTP over
  TCP. `examples/h3_gateway.rs` is a minimal HTTP/3 gateway for trying it out.
- The `proxying request` and `proxying UDP request` logs now carry a `transport` field, `quic`
  or `tcp`, telling whether that tunnel runs over HTTP/3 or HTTP/1.1. They are written once the
  gateway tunnel is open rather than before dialing it.

### Changed

- The per-request logs (`proxying request`, `proxying UDP request`, `direct request`,
  `direct UDP request`) prefix `target` with `tcp:` or `udp:`, and the proxying ones no longer
  carry the `gateway` URL: it was the gateway logged at startup followed by that same target.

## 0.4.0 - 2026-09-22

### Added

- **The SOCKS5 listener now accepts `UDP ASSOCIATE` (RFC 1928 §7)**, not only `CONNECT`. A
  local UDP relay socket is opened and handed back to the client; each destination the
  client's datagrams name gets its own tunnel, chosen by the same routing rules as `CONNECT`
  targets — through the gateway on a `/udp:host:port` tunnel (mirroring `/tcp:host:port`) when
  a rule proxies it, connected directly otherwise. Multiple destinations can be used within one
  association. A tunnel with nothing in either direction for 60 seconds is closed, since UDP has
  no close signal of its own; so is the whole association once its control connection closes.
  Requires a gateway (`ws2tcp-router` 0.2.0 or later) that answers `/udp:` tunnels.

## 0.3.1 - 2026-09-21

### Fixed

- **With `Settings::upstream_proxy` set, all outgoing connections go through it**, not only the
  ones to the gateway. Requests that a routing rule sends direct are now connected by the
  upstream proxy (`CONNECT`, or SOCKS5 with the hostname resolved by the proxy for `http://` and
  `socks5h://`) instead of from the local machine, and the rule lists are downloaded through it
  as well. Until now both bypassed it, so a machine with no direct network access could not
  reach direct targets or load its rules. The rule list download also ignores the proxy
  environment variables while an upstream proxy is set.

## 0.3.0 - 2026-09-21

### Added

- `Settings::upstream_proxy` (an `UpstreamProxy`; `SettingsOverrides::upstream_proxy` and
  `upstream_proxy` in the config file) makes every connection to the gateway go through a proxy
  server: the tunnels, the health check and the token requests. `UpstreamProxy::parse` accepts
  `http://` (an HTTP proxy, used with `CONNECT`), `socks5h://` (the proxy resolves hostnames) and
  `socks5://` (hostnames are resolved locally) URLs, with optional percent-encoded `user:pass@`
  credentials. Requests that a routing rule sends direct do not use it, and the proxy environment
  variables are ignored. Logs and errors name the proxy but never show its credentials. A blank
  value means no proxy, and in `SettingsOverrides` overrides one from the file.

### Changed

- **`Settings` has a new public field, `upstream_proxy`**, so code that builds it with a struct
  literal has to set it (`None` for no proxy).

## 0.2.0 - 2026-09-20

### Added

- `Settings::auth_mode` (an `AuthMode`; also in `SettingsOverrides`, and `auth_mode` in the
  config file) chooses how the client authenticates to the gateway, one method at a time:
  - `AuthMode::Token`, the default: no health check. `run_proxy` logs in with the Basic Auth
    credentials (`POST /auth/token`, over `http(s)://` on the gateway's host, port and path
    prefix), and that login is the check. Tunnels use `Authorization: Bearer <access token>`,
    renewed with the refresh token (`POST /auth/refresh`) once 80% of its lifetime is used,
    by a background task that needs neither a tunnel nor the embedding application (it ends
    with the session, runs at most once a second, and backs off from 5 seconds to 5 minutes
    after failures); when the router refuses the refresh token (it expired, was revoked, or
    the router restarted) the client logs in again. Tunnels still check the token when they
    open, as a safety net: a token that is due is renewed first, a tunnel that the gateway
    answers with `401` renews the token and is tried once more, and concurrent tunnels share
    one renewal. There is no fallback to Basic Auth: rejected credentials fail with
    `GatewayCheckError::Unauthorized`, and any other failure to log in with the new
    `GatewayCheckError::LoginFailed`. Tokens are never logged.
  - `AuthMode::Basic`: what `run_proxy` always did, the health check and Basic Auth on every
    connection. Kept for compatibility with gateways that have no token authentication, and
    to be phased out; it logs a warning on startup.

### Changed

- **`run_proxy` sends nothing at startup without credentials.** Authentication is not enabled,
  so there is no health check and the proxy starts right away, in either mode. The health
  check now only runs in `AuthMode::Basic` with credentials.
- **The default is `AuthMode::Token`**, so a gateway without token authentication needs
  `AuthMode::Basic`.
- The health check no longer reads the `X-Ws2tcp-Token` response header, and tunnel requests no
  longer send that header: `ws2tcp-router` replaced it with the real token authentication and
  ignores it. `Authorization` header values are now marked sensitive.
- New dependency: `serde_json`.
- `Settings` and `SettingsOverrides` have a new field `auth_mode`, and `GatewayCheckError` a
  new variant `LoginFailed`: code that builds these structs or matches the enum exhaustively
  needs updating.

## 0.1.9 - 2026-09-19

### Added

- `run_proxy` and `run_proxy_with_mode_updates` now check the gateway before
  loading routing rules or binding any port: a websocket handshake on the
  gateway root, with the configured credentials, custom headers and TLS
  settings, which must answer with the `ws2tcp-router` health check message.
  On failure they return a `GatewayCheckError` inside the `anyhow::Error`
  (`downcast_ref` it): `Unauthorized { credentials_configured }` for `401`, and
  `Failed(reason)` for an unreachable gateway, a timeout (10 seconds), or a
  gateway that does not answer like `ws2tcp-router`.

- When the gateway's health check response carries an `X-Ws2tcp-Token` header,
  the token is kept for the lifetime of the proxy and sent as the same header
  on every tunnel request, next to the Basic Auth header (replacing any
  custom header of that name). It is marked sensitive and never logged. A
  gateway that sends no token is still accepted. `ws2tcp-router` does not
  verify the token yet.

### Changed

- Embedders (such as `ws2tcp-local-ffi`) now get an error from `run_proxy`
  when the gateway check fails, and need a `ws2tcp-router` that supports the
  `/` health check.

## 0.1.8 - 2026-09-19

### Added

- Added `Settings.headers` and `Settings::add_header`, letting embedding
  frontends send custom headers (for example `User-Agent`) on the gateway
  websocket handshake. Adding the same name again replaces the earlier value;
  headers owned by the websocket handshake (`Host`, `Connection`, `Upgrade`,
  `Sec-WebSocket-*`) are rejected.

### Removed

- Removed `Settings.client_label`; use `Settings::add_header("User-Agent", ..)`
  instead. gfwlist HTTP requests now send only `ws2tcp-local-core/<version>`.

## 0.1.7 - 2026-09-17

### Added

- Added `Settings.client_label`, an optional identifier for the embedding
  frontend (e.g. `cli/0.1.18`, `ws2tcp-local-qt/0.3.2`). When set, it is
  included in the `User-Agent` header sent with gfwlist HTTP requests, so the
  server can tell which frontend is making the request. Not user-configurable
  via `--config`/CLI flags; callers set it directly on `Settings` after
  `resolve()`.

## 0.1.6 - 2026-09-09

### Added

- Added an optional local SOCKS5 listener (`Settings.socks_listen`), sharing
  the same gateway, routing rules, and proxy mode as the existing HTTP
  listener. Only the no-authentication SOCKS5 method is supported;
  domain-name targets (ATYP 0x03) are forwarded as hostnames rather than
  resolved locally, matching `socks5h` semantics. Disabled unless
  `socks_listen` is set.

## 0.1.5 - 2026-09-07

### Removed

- Removed `init_logging` and the `tracing-subscriber` dependency. This crate
  is embedded by multiple frontends (CLI, FFI, GUI) that each need their own
  logging setup (stdout, systemd journal, an FFI callback, ...), so installing
  a global `tracing` subscriber does not belong in a shared library. Callers
  should initialize their own subscriber before invoking `run_proxy`.

## 0.1.4 - 2026-09-05

### Changed

- Download gfwlist from the primary mirror
  `https://wangguofang.net/raw.githubusercontent.com/gfwlist/gfwlist/refs/heads/master/gfwlist.txt`
  first, falling back to `https://gitlab.com/gfwlist/gfwlist/raw/master/gfwlist.txt`
  when the primary URL is unreachable.

## 0.1.3 - 2026-08-24

### Changed

- Replaced `verify_server_certificate` with the curl-style `insecure` setting.
- Enabled TLS server certificate verification by default and use the insecure
  connector only when explicitly requested.

## 0.1.2 - 2026-07-14

### Changed

- Check the platform gfwlist cache for read and write access when automatic
  routing rules start loading.
- Fall back to an in-memory gfwlist cache when the disk cache is unavailable at
  startup or fails during a later read or write.
- Keep the downloaded rules usable when disk cache access fails instead of
  falling back to direct routing.

## 0.1.5 - 2026-07-08

### Changed

- Changed auto proxy rule loading from startup-only loading to periodic hot reload.
- Added configurable rule refresh interval with `--rule-refresh-interval-secs` and `rule_refresh_interval_secs`; the default is 60 seconds.
- Kept gfwlist downloads conditional on remote `Last-Modified` changes so unchanged lists continue to use the local cache.
- Added hot reload for custom domain rules using the custom rules file modification time.
- Changed auto mode fallback behavior to route directly when rules are unavailable, while still proxying only hosts matched by loaded rules.
- Replaced active routing rules atomically on successful refresh and kept the previous active rules when refresh fails.
- Updated English and Chinese documentation plus the example TOML configuration for the new rule refresh behavior.
