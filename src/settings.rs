use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use url::Url;

use crate::{http3::Mode as Http3Mode, upstream::UpstreamProxy};

pub const DEFAULT_BUFFER_SIZE: usize = 16 * 1024;
pub const DEFAULT_LISTEN: &str = "127.0.0.1:3128";
pub const DEFAULT_GATEWAY: &str = "wss://wangguofang.net/tunnel";
pub const DEFAULT_RULE_REFRESH_INTERVAL_SECS: u64 = 60;
/// Where the gfwlist is downloaded from when no list is configured, tried in order.
pub const DEFAULT_GFWLIST_URLS: &[&str] = &[
    "https://wangguofang.net/raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt",
    "https://gitlab.com/gfwlist/gfwlist/raw/master/gfwlist.txt",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    Auto,
    Global,
    Direct,
}

/// Address families synthesized by TUN before selecting a route.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FakeIpFamily {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
}

/// How the client authenticates to the gateway. Exactly one is used at a time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    /// No health check: log in for an access token on startup (the login is the check), then
    /// open tunnels with `Bearer` tokens that are renewed as needed. Needs a gateway with token
    /// authentication (a `ws2tcp-router` has it when its Basic credentials are configured). The
    /// default.
    ///
    /// Logging in takes credentials. Without any there is nothing to log in with, and the
    /// gateway is used anonymously, after a health check.
    #[default]
    Token,
    /// A health check on startup, then Basic Auth on every connection. Kept for compatibility
    /// with gateways that have no token authentication, and to be phased out.
    Basic,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub learning: Option<crate::Learning>,
    pub listen: SocketAddr,
    pub socks_listen: Option<SocketAddr>,
    pub gateway: String,
    pub basic_auth: Option<String>,
    pub buffer_size: usize,
    pub log_level: Option<String>,
    pub custom_domain_rules: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub rule_refresh_interval: Duration,
    /// Where the gfwlist is downloaded from in auto proxy mode, tried in order until one works.
    /// Never empty; [`resolve_gfwlist_urls`] fills in [`DEFAULT_GFWLIST_URLS`]. A configured list
    /// replaces the default one: the default sources are not tried after it.
    pub gfwlist_urls: Vec<String>,
    pub fake_ip_family: FakeIpFamily,
    pub proxy_mode: ProxyMode,
    pub insecure: bool,
    /// How gateway tunnels use HTTP/3 (WebSocket over QUIC, RFC 9220). `Preferred` falls back to
    /// HTTP/1.1 over TCP when the gateway or the network does not allow it, and is ignored with a
    /// `ws` gateway or an upstream proxy (QUIC cannot pass through one). `Only` has no fallback:
    /// when HTTP/3 does not work, tunnels fail, and a `ws` gateway or an upstream proxy is refused
    /// at startup.
    pub http3: Http3Mode,
    pub auth_mode: AuthMode,
    /// A proxy server (`http://`, `socks5h://` or `socks5://`) that all outgoing connections are
    /// made through: to the gateway, direct requests, and the downloads of the rule lists.
    pub upstream_proxy: Option<UpstreamProxy>,
    /// Extra headers sent on the gateway websocket handshake. Not configurable via
    /// `--config`/CLI flags; embedding frontends add them after `resolve()` with
    /// [`Settings::add_header`] (e.g. to identify themselves via `User-Agent`).
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl Settings {
    /// Adds a header to the gateway websocket handshake. Adding the same name
    /// again replaces the earlier value. Headers that belong to the websocket
    /// handshake itself (`Host`, `Connection`, `Upgrade`, `Sec-WebSocket-*`) are
    /// rejected; `Authorization` may be overridden.
    pub fn add_header(&mut self, name: &str, value: &str) -> Result<()> {
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .with_context(|| format!("invalid header name {name:?}"))?;
        let value = HeaderValue::from_str(value)
            .with_context(|| format!("invalid value for header {name}"))?;

        let lowered = name.as_str();
        if matches!(lowered, "host" | "connection" | "upgrade")
            || lowered.starts_with("sec-websocket-")
        {
            bail!("header {name} is reserved for the websocket handshake");
        }

        self.headers.retain(|(existing, _)| *existing != name);
        self.headers.push((name, value));
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
struct FileSettings {
    learning: Option<crate::learning::Options>,
    listen: Option<SocketAddr>,
    socks_listen: Option<SocketAddr>,
    gateway: Option<String>,
    basic_auth: Option<String>,
    buffer_size: Option<usize>,
    log_level: Option<String>,
    custom_domain_rules: Option<PathBuf>,
    connect_timeout_secs: Option<u64>,
    rule_refresh_interval_secs: Option<u64>,
    gfwlist_urls: Option<Vec<String>>,
    #[serde(alias = "dns_family")]
    fake_ip_family: Option<FakeIpFamily>,
    proxy_mode: Option<ProxyMode>,
    insecure: Option<bool>,
    http3: Option<Http3Mode>,
    /// Replaced by `http3 = "only"`; kept so that an old file is refused instead of ignored.
    http3_only: Option<bool>,
    auth_mode: Option<AuthMode>,
    upstream_proxy: Option<String>,
}

#[derive(Debug, Default)]
pub struct SettingsOverrides {
    pub config: Option<PathBuf>,
    pub listen: Option<SocketAddr>,
    pub socks_listen: Option<SocketAddr>,
    pub gateway: Option<String>,
    pub basic_auth: Option<String>,
    pub buffer_size: Option<usize>,
    pub log_level: Option<String>,
    pub custom_domain_rules: Option<PathBuf>,
    pub connect_timeout_secs: Option<u64>,
    pub rule_refresh_interval_secs: Option<u64>,
    /// Overrides `gfwlist_urls` from the file. An empty list (or one of only blank entries) means
    /// the default list, and overrides one from the file.
    pub gfwlist_urls: Option<Vec<String>>,
    pub fake_ip_family: Option<FakeIpFamily>,
    pub proxy_mode: Option<ProxyMode>,
    pub insecure: bool,
    /// Overrides `http3` from the file, whatever it says.
    pub http3: Option<Http3Mode>,
    pub auth_mode: Option<AuthMode>,
    /// A blank value means no upstream proxy, and overrides one from the file.
    pub upstream_proxy: Option<String>,
}

impl Settings {
    pub fn resolve(overrides: SettingsOverrides) -> Result<Self> {
        Self::resolve_with_default_mode(overrides, ProxyMode::Auto)
    }

    /// Use a different fallback only when neither CLI nor file specifies a mode.
    pub fn resolve_with_default_mode(
        overrides: SettingsOverrides,
        mode: ProxyMode,
    ) -> Result<Self> {
        let (file_settings, config_dir) = match &overrides.config {
            Some(path) => (
                read_file_settings(path)?,
                path.parent().map(Path::to_path_buf),
            ),
            None => (FileSettings::default(), None),
        };

        let listen = overrides
            .listen
            .or(file_settings.listen)
            .or_else(|| DEFAULT_LISTEN.parse().ok())
            .ok_or_else(|| anyhow!("invalid default listen address {DEFAULT_LISTEN}"))?;
        let gateway = overrides
            .gateway
            .or(file_settings.gateway)
            .unwrap_or_else(|| DEFAULT_GATEWAY.to_owned());
        let buffer_size = overrides
            .buffer_size
            .or(file_settings.buffer_size)
            .unwrap_or(DEFAULT_BUFFER_SIZE);
        if buffer_size == 0 {
            bail!("--buffer-size must be greater than 0");
        }
        let rule_refresh_interval_secs = overrides
            .rule_refresh_interval_secs
            .or(file_settings.rule_refresh_interval_secs)
            .unwrap_or(DEFAULT_RULE_REFRESH_INTERVAL_SECS);
        if rule_refresh_interval_secs == 0 {
            bail!("--rule-refresh-interval-secs must be greater than 0");
        }

        if file_settings.http3_only == Some(true) {
            bail!("http3_only is no longer a setting; use http3 = \"only\"");
        }

        let seconds = overrides
            .connect_timeout_secs
            .or(file_settings.connect_timeout_secs)
            .unwrap_or(10);
        if seconds == 0 {
            bail!("connect_timeout_secs must be positive");
        }
        Ok(Self {
            learning: file_settings
                .learning
                .unwrap_or_default()
                .open(config_dir.as_deref())?,
            connect_timeout: Duration::from_secs(seconds),
            listen,
            socks_listen: overrides.socks_listen.or(file_settings.socks_listen),
            gateway,
            basic_auth: overrides.basic_auth.or(file_settings.basic_auth),
            buffer_size,
            log_level: overrides.log_level.or(file_settings.log_level),
            custom_domain_rules: overrides.custom_domain_rules.or_else(|| {
                file_settings
                    .custom_domain_rules
                    .map(|path| resolve_config_relative_path(path, config_dir.as_deref()))
            }),
            rule_refresh_interval: Duration::from_secs(rule_refresh_interval_secs),
            gfwlist_urls: resolve_gfwlist_urls(
                overrides.gfwlist_urls.or(file_settings.gfwlist_urls),
            )?,
            fake_ip_family: overrides
                .fake_ip_family
                .or(file_settings.fake_ip_family)
                .unwrap_or_default(),
            proxy_mode: overrides
                .proxy_mode
                .or(file_settings.proxy_mode)
                .unwrap_or(mode),
            insecure: if overrides.insecure {
                true
            } else {
                file_settings.insecure.unwrap_or(false)
            },
            http3: overrides.http3.or(file_settings.http3).unwrap_or_default(),
            auth_mode: overrides
                .auth_mode
                .or(file_settings.auth_mode)
                .unwrap_or_default(),
            upstream_proxy: UpstreamProxy::parse_optional(
                overrides
                    .upstream_proxy
                    .or(file_settings.upstream_proxy)
                    .as_deref(),
            )?,
            headers: Vec::new(),
        })
    }
}

/// The gfwlist sources to use: the given ones, trimmed and with blank entries dropped, or
/// [`DEFAULT_GFWLIST_URLS`] when that leaves none. Each must be an `http://` or `https://` URL.
pub fn resolve_gfwlist_urls(urls: Option<Vec<String>>) -> Result<Vec<String>> {
    let urls: Vec<String> = urls
        .unwrap_or_default()
        .into_iter()
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
        .collect();
    if urls.is_empty() {
        return Ok(DEFAULT_GFWLIST_URLS
            .iter()
            .map(|&url| url.to_owned())
            .collect());
    }

    for url in &urls {
        let parsed = Url::parse(url).with_context(|| format!("invalid gfwlist URL {url:?}"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            bail!("invalid gfwlist URL {url:?}: must be an http:// or https:// URL");
        }
    }
    Ok(urls)
}

fn resolve_config_relative_path(path: PathBuf, config_dir: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        return path;
    }

    match config_dir {
        Some(dir) => dir.join(path),
        None => path,
    }
}

fn read_file_settings(path: &Path) -> Result<FileSettings> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    toml::from_str(&contents)
        .with_context(|| format!("failed to parse config file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overrides_with_config(config: Option<std::path::PathBuf>) -> SettingsOverrides {
        SettingsOverrides {
            config,
            listen: None,
            socks_listen: None,
            gateway: None,
            basic_auth: None,
            buffer_size: None,
            log_level: None,
            custom_domain_rules: None,
            connect_timeout_secs: None,
            rule_refresh_interval_secs: None,
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: None,
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        }
    }

    fn empty_settings() -> Settings {
        Settings {
            listen: DEFAULT_LISTEN.parse().unwrap(),
            socks_listen: None,
            gateway: "ws://example.com".to_owned(),
            basic_auth: None,
            buffer_size: DEFAULT_BUFFER_SIZE,
            log_level: None,
            custom_domain_rules: None,
            learning: None,
            connect_timeout: Duration::from_secs(10),
            rule_refresh_interval: Duration::from_secs(DEFAULT_RULE_REFRESH_INTERVAL_SECS),
            gfwlist_urls: resolve_gfwlist_urls(None).unwrap(),
            fake_ip_family: FakeIpFamily::Dual,
            proxy_mode: ProxyMode::Global,
            insecure: false,
            http3: Http3Mode::Off,
            auth_mode: AuthMode::Basic,
            upstream_proxy: None,
            headers: Vec::new(),
        }
    }

    #[test]
    fn add_header_replaces_same_name() {
        let mut settings = empty_settings();
        settings.add_header("User-Agent", "first").unwrap();
        settings.add_header("user-agent", "second").unwrap();
        settings.add_header("X-Extra", "1").unwrap();

        assert_eq!(settings.headers.len(), 2);
        assert_eq!(settings.headers[0].0, "user-agent");
        assert_eq!(settings.headers[0].1, "second");
        assert_eq!(settings.headers[1].0, "x-extra");
    }

    #[test]
    fn add_header_rejects_invalid_and_reserved() {
        let mut settings = empty_settings();
        assert!(settings.add_header("bad name", "x").is_err());
        assert!(settings.add_header("X-Bad", "line\nbreak").is_err());
        assert!(settings.add_header("Host", "x").is_err());
        assert!(settings.add_header("Upgrade", "x").is_err());
        assert!(settings.add_header("Sec-WebSocket-Key", "x").is_err());
        assert!(settings.headers.is_empty());
    }

    #[test]
    fn fake_ip_family_defaults_to_dual_and_accepts_legacy_key() {
        let defaults = Settings::resolve(overrides_with_config(None)).unwrap();
        assert_eq!(defaults.fake_ip_family, FakeIpFamily::Dual);
        for key in ["fake_ip_family", "dns_family"] {
            let file: FileSettings = toml::from_str(&format!("{key} = 'ipv6'")).unwrap();
            assert_eq!(file.fake_ip_family, Some(FakeIpFamily::Ipv6));
        }
    }

    #[test]
    fn defaults_missing_gateway() {
        let settings = Settings::resolve(overrides_with_config(None)).unwrap();
        assert_eq!(settings.gateway, DEFAULT_GATEWAY);
    }

    #[test]
    fn resolves_cli_only_settings() {
        let settings = Settings::resolve(SettingsOverrides {
            config: None,
            listen: Some("127.0.0.1:9000".parse().unwrap()),
            socks_listen: None,
            gateway: Some("wss://example.com/ws".to_owned()),
            basic_auth: Some("user:pass".to_owned()),
            buffer_size: Some(4096),
            log_level: Some("debug".to_owned()),
            custom_domain_rules: Some("cli-domains.txt".into()),
            connect_timeout_secs: None,
            rule_refresh_interval_secs: Some(30),
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: Some(ProxyMode::Global),
            insecure: true,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();

        assert_eq!(settings.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(settings.gateway, "wss://example.com/ws");
        assert_eq!(settings.basic_auth.as_deref(), Some("user:pass"));
        assert_eq!(settings.buffer_size, 4096);
        assert_eq!(settings.log_level.as_deref(), Some("debug"));
        assert_eq!(
            settings.custom_domain_rules.as_deref(),
            Some(Path::new("cli-domains.txt"))
        );
        assert_eq!(settings.rule_refresh_interval, Duration::from_secs(30));
        assert_eq!(settings.proxy_mode, ProxyMode::Global);
        assert!(settings.insecure);
    }

    #[test]
    fn cli_overrides_file_settings() {
        let config_path = std::env::temp_dir().join(format!(
            "ws2tcp-local-test-{}-{}.toml",
            std::process::id(),
            "cli-overrides"
        ));
        fs::write(
            &config_path,
            r#"
listen = "127.0.0.1:8000"
gateway = "wss://file.example/ws"
basic_auth = "file:secret"
buffer_size = 1024
log_level = "info"
custom_domain_rules = "file-domains.txt"
rule_refresh_interval_secs = 45
proxy_mode = "auto"
insecure = true
"#,
        )
        .unwrap();

        let settings = Settings::resolve(SettingsOverrides {
            config: Some(config_path.clone()),
            listen: Some("127.0.0.1:9000".parse().unwrap()),
            socks_listen: None,
            gateway: Some("wss://cli.example/ws".to_owned()),
            basic_auth: Some("cli:secret".to_owned()),
            buffer_size: Some(2048),
            log_level: Some("debug".to_owned()),
            custom_domain_rules: Some("cli-domains.txt".into()),
            connect_timeout_secs: None,
            rule_refresh_interval_secs: Some(30),
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: Some(ProxyMode::Global),
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();
        let _ = fs::remove_file(&config_path);

        assert_eq!(settings.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(settings.gateway, "wss://cli.example/ws");
        assert_eq!(settings.basic_auth.as_deref(), Some("cli:secret"));
        assert_eq!(settings.buffer_size, 2048);
        assert_eq!(settings.log_level.as_deref(), Some("debug"));
        assert_eq!(
            settings.custom_domain_rules.as_deref(),
            Some(Path::new("cli-domains.txt"))
        );
        assert_eq!(settings.rule_refresh_interval, Duration::from_secs(30));
        assert_eq!(settings.proxy_mode, ProxyMode::Global);
        assert!(settings.insecure);
    }

    #[test]
    fn resolves_file_only_settings() {
        let config_path = std::env::temp_dir().join(format!(
            "ws2tcp-local-test-{}-{}.toml",
            std::process::id(),
            "file-only"
        ));
        fs::write(
            &config_path,
            r#"
listen = "127.0.0.1:7000"
gateway = "wss://file.example/ws"
buffer_size = 8192
log_level = "info"
custom_domain_rules = "custom-domains.txt"
rule_refresh_interval_secs = 45
connect_timeout_secs = 7
proxy_mode = "global"
insecure = true
http3 = true
"#,
        )
        .unwrap();

        let settings = Settings::resolve(overrides_with_config(Some(config_path.clone()))).unwrap();
        let _ = fs::remove_file(&config_path);

        assert_eq!(settings.http3, Http3Mode::Preferred);
        assert_eq!(settings.listen, "127.0.0.1:7000".parse().unwrap());
        assert_eq!(settings.gateway, "wss://file.example/ws");
        assert_eq!(settings.basic_auth, None);
        assert_eq!(settings.buffer_size, 8192);
        assert_eq!(settings.log_level.as_deref(), Some("info"));
        assert_eq!(
            settings.custom_domain_rules.as_deref(),
            Some(config_path.with_file_name("custom-domains.txt").as_path())
        );
        assert_eq!(settings.connect_timeout, Duration::from_secs(7));
        assert_eq!(settings.rule_refresh_interval, Duration::from_secs(45));
        assert_eq!(settings.proxy_mode, ProxyMode::Global);
        assert!(settings.insecure);
    }

    #[test]
    fn connect_timeout_defaults_to_ten_seconds_and_rejects_zero() {
        let mut args = overrides_with_config(None);
        assert_eq!(
            Settings::resolve(overrides_with_config(None))
                .unwrap()
                .connect_timeout,
            Duration::from_secs(10)
        );
        args.connect_timeout_secs = Some(0);
        assert!(
            Settings::resolve(args)
                .unwrap_err()
                .to_string()
                .contains("connect_timeout_secs")
        );
    }

    #[test]
    fn verifies_server_certificate_by_default() {
        let settings = Settings::resolve(SettingsOverrides {
            config: None,
            listen: None,
            socks_listen: None,
            gateway: Some("wss://example.com/ws".to_owned()),
            basic_auth: None,
            buffer_size: None,
            log_level: None,
            custom_domain_rules: None,
            connect_timeout_secs: None,
            rule_refresh_interval_secs: None,
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: None,
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();

        assert!(!settings.insecure);
    }

    #[test]
    fn uses_auto_proxy_mode_by_default() {
        let settings = Settings::resolve(SettingsOverrides {
            config: None,
            listen: None,
            socks_listen: None,
            gateway: Some("wss://example.com/ws".to_owned()),
            basic_auth: None,
            buffer_size: None,
            log_level: None,
            custom_domain_rules: None,
            connect_timeout_secs: None,
            rule_refresh_interval_secs: None,
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: None,
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();

        assert_eq!(settings.proxy_mode, ProxyMode::Auto);
    }

    #[test]
    fn uses_default_listen_address() {
        let settings = Settings::resolve(SettingsOverrides {
            config: None,
            listen: None,
            socks_listen: None,
            gateway: Some("wss://example.com/ws".to_owned()),
            basic_auth: None,
            buffer_size: None,
            log_level: None,
            custom_domain_rules: None,
            connect_timeout_secs: None,
            rule_refresh_interval_secs: None,
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: None,
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();

        assert_eq!(settings.listen, "127.0.0.1:3128".parse().unwrap());
    }

    #[test]
    fn uses_default_rule_refresh_interval() {
        let settings = Settings::resolve(SettingsOverrides {
            config: None,
            listen: None,
            socks_listen: None,
            gateway: Some("wss://example.com/ws".to_owned()),
            basic_auth: None,
            buffer_size: None,
            log_level: None,
            custom_domain_rules: None,
            connect_timeout_secs: None,
            rule_refresh_interval_secs: None,
            gfwlist_urls: None,
            fake_ip_family: None,
            proxy_mode: None,
            insecure: false,
            http3: None,
            auth_mode: None,
            upstream_proxy: None,
        })
        .unwrap();

        assert_eq!(
            settings.rule_refresh_interval,
            Duration::from_secs(DEFAULT_RULE_REFRESH_INTERVAL_SECS)
        );
    }

    #[test]
    fn rejects_zero_rule_refresh_interval() {
        assert!(
            Settings::resolve(SettingsOverrides {
                config: None,
                listen: None,
                socks_listen: None,
                gateway: Some("wss://example.com/ws".to_owned()),
                basic_auth: None,
                buffer_size: None,
                log_level: None,
                custom_domain_rules: None,
                connect_timeout_secs: None,
                rule_refresh_interval_secs: Some(0),
                gfwlist_urls: None,
                fake_ip_family: None,
                proxy_mode: None,
                insecure: false,
                http3: None,
                auth_mode: None,
                upstream_proxy: None,
            })
            .is_err()
        );
    }

    #[test]
    fn gfwlist_urls_default_and_can_come_from_the_file_or_the_flag() {
        let default_urls: Vec<String> = DEFAULT_GFWLIST_URLS
            .iter()
            .map(|&url| url.to_owned())
            .collect();
        let resolve = |config: Option<PathBuf>, urls: Option<Vec<&str>>| {
            Settings::resolve(SettingsOverrides {
                gateway: Some("wss://example.com/ws".to_owned()),
                gfwlist_urls: urls.map(|urls| urls.into_iter().map(str::to_owned).collect()),
                ..overrides_with_config(config)
            })
            .map(|settings| settings.gfwlist_urls)
        };

        assert_eq!(resolve(None, None).unwrap(), default_urls);

        let config_path = std::env::temp_dir().join(format!(
            "ws2tcp-local-test-{}-{}.toml",
            std::process::id(),
            "gfwlist-urls"
        ));
        fs::write(
            &config_path,
            r#"gfwlist_urls = ["https://file.example/gfwlist.txt", " http://mirror.example/g "]"#,
        )
        .unwrap();
        let from_file = resolve(Some(config_path.clone()), None);
        let from_flag = resolve(
            Some(config_path.clone()),
            Some(vec!["https://cli.example/gfwlist.txt"]),
        );
        let blank_flag = resolve(Some(config_path.clone()), Some(vec!["", "  "]));
        let _ = fs::remove_file(&config_path);

        assert_eq!(
            from_file.unwrap(),
            [
                "https://file.example/gfwlist.txt",
                "http://mirror.example/g"
            ]
        );
        assert_eq!(from_flag.unwrap(), ["https://cli.example/gfwlist.txt"]);
        assert_eq!(blank_flag.unwrap(), default_urls);
    }

    #[test]
    fn rejects_gfwlist_urls_that_are_not_http() {
        for url in [
            "ftp://example.com/gfwlist.txt",
            "example.com/gfwlist.txt",
            "file:///gfwlist.txt",
        ] {
            let err = resolve_gfwlist_urls(Some(vec![url.to_owned()])).unwrap_err();
            assert!(
                format!("{err:#}").contains("invalid gfwlist URL"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn auth_mode_defaults_to_token_and_can_come_from_the_file_or_the_flag() {
        let resolve = |config: Option<PathBuf>, flag: Option<AuthMode>| {
            Settings::resolve(SettingsOverrides {
                config,
                gateway: Some("wss://example.com/ws".to_owned()),
                auth_mode: flag,
                ..SettingsOverrides::default()
            })
            .unwrap()
            .auth_mode
        };

        assert_eq!(resolve(None, None), AuthMode::Token);
        assert_eq!(resolve(None, Some(AuthMode::Basic)), AuthMode::Basic);

        let config_path = std::env::temp_dir().join(format!(
            "ws2tcp-local-test-{}-auth-mode.toml",
            std::process::id()
        ));
        fs::write(&config_path, "auth_mode = \"basic\"\n").unwrap();
        assert_eq!(resolve(Some(config_path.clone()), None), AuthMode::Basic);
        // The command line wins over the file.
        assert_eq!(
            resolve(Some(config_path.clone()), Some(AuthMode::Token)),
            AuthMode::Token
        );

        fs::write(&config_path, "auth_mode = \"both\"\n").unwrap();
        assert!(
            Settings::resolve(SettingsOverrides {
                config: Some(config_path.clone()),
                gateway: Some("wss://example.com/ws".to_owned()),
                ..SettingsOverrides::default()
            })
            .is_err()
        );
        let _ = fs::remove_file(&config_path);
    }

    #[test]
    fn upstream_proxy_comes_from_the_file_and_the_command_line_wins() {
        let resolve = |config: Option<PathBuf>, flag: Option<&str>| {
            Settings::resolve(SettingsOverrides {
                config,
                gateway: Some("wss://example.com/ws".to_owned()),
                upstream_proxy: flag.map(str::to_owned),
                ..SettingsOverrides::default()
            })
            .map(|settings| settings.upstream_proxy.map(|proxy| proxy.to_string()))
        };

        assert_eq!(resolve(None, None).unwrap(), None);
        assert_eq!(
            resolve(None, Some("socks5h://u:p@127.0.0.1:1080"))
                .unwrap()
                .as_deref(),
            Some("socks5h://127.0.0.1:1080")
        );
        assert!(resolve(None, Some("ftp://127.0.0.1:21")).is_err());

        let config_path = std::env::temp_dir().join(format!(
            "ws2tcp-local-test-{}-upstream-proxy.toml",
            std::process::id()
        ));
        fs::write(
            &config_path,
            "upstream_proxy = \"http://file.example:3128\"\n",
        )
        .unwrap();
        assert_eq!(
            resolve(Some(config_path.clone()), None).unwrap().as_deref(),
            Some("http://file.example:3128")
        );
        assert_eq!(
            resolve(
                Some(config_path.clone()),
                Some("socks5h://cli.example:1080")
            )
            .unwrap()
            .as_deref(),
            Some("socks5h://cli.example:1080")
        );
        // A blank value on the command line turns the proxy from the file off.
        assert_eq!(resolve(Some(config_path.clone()), Some("")).unwrap(), None);
        let _ = fs::remove_file(&config_path);
    }

    fn http3_from(file: Option<&str>, flag: Option<Http3Mode>) -> Result<Http3Mode> {
        let config = file.map(|body| {
            let path = std::env::temp_dir().join(format!(
                "ws2tcp-local-http3-{}-{}.toml",
                std::process::id(),
                body.len()
            ));
            fs::write(&path, format!("gateway = \"wss://example.com\"\n{body}\n")).unwrap();
            path
        });
        let result = Settings::resolve(SettingsOverrides {
            config: config.clone(),
            gateway: Some("wss://example.com".to_owned()),
            http3: flag,
            ..Default::default()
        });
        if let Some(path) = config {
            let _ = fs::remove_file(path);
        }
        result.map(|settings| settings.http3)
    }

    #[test]
    fn http3_mode_comes_from_the_flag_or_the_file() {
        assert_eq!(http3_from(None, None).unwrap(), Http3Mode::Off);
        assert_eq!(
            http3_from(None, Some(Http3Mode::Preferred)).unwrap(),
            Http3Mode::Preferred
        );
        assert_eq!(
            http3_from(None, Some(Http3Mode::Only)).unwrap(),
            Http3Mode::Only
        );
        assert_eq!(
            http3_from(Some("http3 = \"off\""), None).unwrap(),
            Http3Mode::Off
        );
        assert_eq!(
            http3_from(Some("http3 = \"on\""), None).unwrap(),
            Http3Mode::Preferred
        );
        assert_eq!(
            http3_from(Some("http3 = \"only\""), None).unwrap(),
            Http3Mode::Only
        );
        // A boolean from before there were three modes.
        assert_eq!(
            http3_from(Some("http3 = true"), None).unwrap(),
            Http3Mode::Preferred
        );
        assert_eq!(
            http3_from(Some("http3 = false"), None).unwrap(),
            Http3Mode::Off
        );
        // The flag wins over the file, even to turn HTTP/3 off.
        assert_eq!(
            http3_from(Some("http3 = \"only\""), Some(Http3Mode::Off)).unwrap(),
            Http3Mode::Off
        );
    }

    #[test]
    fn a_bad_or_retired_http3_setting_is_an_error() {
        assert!(http3_from(Some("http3 = \"sometimes\""), None).is_err());
        assert!(http3_from(Some("http3_only = true"), None).is_err());
    }
}
