mod auth;
mod dns;
mod gateway;
mod gateway_check;
mod http3;
mod http_proxy;
mod learning;
pub use learning::{Learning, Options as LearningOptions};
mod routing_rules;
pub mod service;
mod session;
pub mod settings;
mod socks5;
mod tls;
#[cfg(any(
    all(feature = "tun", any(target_os = "linux", windows)),
    all(feature = "apple-tun", any(target_os = "macos", target_os = "ios"))
))]
mod tun;
#[cfg(all(feature = "apple-tun", any(target_os = "macos", target_os = "ios")))]
pub use tun::apple::run_packet_flow;
mod tunnel;
mod upstream;

pub use dns::run_dns_forwarder;
pub use gateway_check::GatewayCheckError;
pub use http3::{
    Http3ConnInfo, Http3Snapshot, Mode as Http3Mode, reset_sessions, snapshot as http3_snapshot,
};
pub use service::{
    http3_mode, http3_unusable_for, run_proxy, run_proxy_with_mode_updates, run_proxy_with_updates,
};
pub use settings::{
    AuthMode, DEFAULT_BUFFER_SIZE, DEFAULT_GATEWAY, DEFAULT_GFWLIST_URLS, DEFAULT_LISTEN,
    DEFAULT_RULE_REFRESH_INTERVAL_SECS, FakeIpFamily, ProxyMode, Settings, SettingsOverrides,
    resolve_gfwlist_urls,
};
#[cfg(all(feature = "tun", any(target_os = "linux", windows)))]
pub use tun::{TunConfig, run_proxy_with_tun};
pub use upstream::UpstreamProxy;

#[cfg(all(windows, feature = "tun-service"))]
pub use tun::broker;
