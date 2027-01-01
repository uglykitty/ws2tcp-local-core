//! Opt-in observations for auto-mode direct TCP connections. Rules are never changed here.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Options {
    enabled: bool,
    fallback: bool,
    direct_timeout_secs: u64,
    min_failures: usize,
    gateway_success_rate: f64,
    window_hours: u64,
    expire_days: u64,
    file: PathBuf,
    auto_apply: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            enabled: false,
            fallback: true,
            direct_timeout_secs: 3,
            min_failures: 3,
            gateway_success_rate: 0.8,
            window_hours: 24,
            expire_days: 7,
            file: "learned-domains.json".into(),
            auto_apply: false,
        }
    }
}

const LIMIT: usize = 50_000;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Event {
    time: u64,
    domain: String,
    port: u16,
    // No error means a successful direct connection.
    error: Option<String>,
    gateway: Option<bool>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn domain(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let suffix = host.rsplit_once('.')?.1;
    if host.len() > 253
        || !suffix.bytes().any(|b| b.is_ascii_alphabetic())
        || matches!(
            suffix,
            "localhost"
                | "local"
                | "lan"
                | "internal"
                | "localdomain"
                | "home"
                | "arpa"
                | "corp"
                | "intranet"
                | "onion"
        )
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        || !matches!(url::Host::parse(&host), Ok(url::Host::Domain(_)))
    {
        return None;
    }
    Some(host)
}

#[derive(Clone, Debug)]
pub struct Learning(Arc<Store>);
#[derive(Debug)]
struct Store {
    opts: Options,
    events: Arc<Mutex<VecDeque<Event>>>,
    notify: Option<std::sync::mpsc::SyncSender<()>>,
    writes: Arc<Mutex<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Store {
    fn drop(&mut self) {
        self.notify.take();
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
    }
}

fn save(path: &Path, events: &VecDeque<Event>) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(events)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

impl Options {
    pub(crate) fn open(mut self, dir: Option<&Path>) -> Result<Option<Learning>> {
        ensure!(!self.auto_apply, "automatic rule changes are unsupported");
        if !self.enabled {
            return Ok(None);
        }
        ensure!(
            self.direct_timeout_secs > 0
                && self.min_failures > 0
                && (0.0..=1.0).contains(&self.gateway_success_rate)
                && self.window_hours > 0
                && self.expire_days <= 3650
                && self.window_hours <= self.expire_days * 24,
            "invalid learning thresholds or retention"
        );
        if let Some(dir) = dir {
            self.file = dir.join(self.file);
        }
        let path = self.file.clone();
        let mut events: VecDeque<Event> = match fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data)
                .with_context(|| format!("invalid learning file {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => VecDeque::new(),
            Err(e) => return Err(e.into()),
        };
        let ttl = self.expire_days * 86400;
        let cutoff = now().saturating_sub(ttl);
        events.retain(|e| e.time >= cutoff && domain(&e.domain).as_ref() == Some(&e.domain));
        events.drain(..events.len().saturating_sub(LIMIT));
        let events = Arc::new(Mutex::new(events));
        let data = events.clone();
        let (notify, rx) = std::sync::mpsc::sync_channel(1);
        // Coalesce bursts and keep serialization and disk I/O off the proxy runtime.
        let writes = Arc::new(Mutex::new(()));
        let lock = writes.clone();
        let writer = std::thread::Builder::new()
            .name("learning-writer".into())
            .spawn(move || {
                use std::sync::mpsc::RecvTimeoutError;
                while rx.recv().is_ok() {
                    // Flush on shutdown even if the batching deadline has not elapsed.
                    let start = std::time::Instant::now();
                    while let Some(wait) = Duration::from_secs(5).checked_sub(start.elapsed()) {
                        match rx.recv_timeout(wait) {
                            Ok(()) => continue,
                            Err(RecvTimeoutError::Disconnected | RecvTimeoutError::Timeout) => break,
                        }
                    }
                    let _guard = lock.lock().unwrap();
                    let snapshot = data.lock().unwrap().clone();
                    if let Err(error) = save(&path, &snapshot) {
                        tracing::warn!(%error, path = %path.display(), "cannot save learning observations");
                    }
                }
            })?;
        Ok(Some(Learning(Arc::new(Store {
            writes,
            opts: self,
            events,
            notify: Some(notify),
            writer: Some(writer),
        }))))
    }
}

#[derive(Default)]
struct Counts {
    ok: usize,
    failed: usize,
    hits: usize,
    misses: usize,
    last: String,
}

impl Learning {
    pub(crate) fn timeout(&self) -> Duration {
        Duration::from_secs(self.0.opts.direct_timeout_secs)
    }
    pub(crate) fn fallback(&self) -> bool {
        self.0.opts.fallback
    }
    fn changed(&self) {
        let _ = self.0.notify.as_ref().unwrap().try_send(());
    }
    pub(crate) fn record(
        &self,
        domain: String,
        port: u16,
        error: Option<&str>,
        gateway: Option<bool>,
    ) {
        let time = now();
        let mut events = self.0.events.lock().unwrap();
        let cutoff = time.saturating_sub(self.0.opts.expire_days * 86400);
        while events.len() >= LIMIT || events.front().is_some_and(|e| e.time < cutoff) {
            events.pop_front();
        }
        events.push_back(Event {
            time,
            domain,
            port,
            error: error.map(String::from),
            gateway,
        });
        drop(events);
        self.changed();
    }
    /// Render a control command. Run outside the async executor as clear waits for disk I/O.
    pub fn report(&self, action: &str) -> Result<String> {
        let opts = &self.0.opts;
        if action == "clear" {
            let _guard = self.0.writes.lock().unwrap();
            let mut events = self.0.events.lock().unwrap();
            save(&opts.file, &VecDeque::new())?;
            events.clear();
            return Ok("ok\n".into());
        }
        let mut rows = BTreeMap::new();
        let cutoff = now().saturating_sub(opts.window_hours * 3600);
        let snapshot = self.0.events.lock().unwrap().clone();
        for e in snapshot.iter().filter(|e| e.time >= cutoff) {
            let c = rows
                .entry((e.domain.clone(), e.port))
                .or_insert_with(Counts::default);
            if let Some(error) = &e.error {
                c.failed += 1;
                c.last.clone_from(error);
                match e.gateway {
                    Some(true) => c.hits += 1,
                    Some(false) => c.misses += 1,
                    None => {}
                }
            } else {
                c.ok += 1
            }
        }
        let mut export = BTreeSet::new();
        let mut list = String::from(
            "DOMAIN:PORT\tDIRECT_OK\tDIRECT_FAIL\tGW_OK\tGW_FAIL\tRATE\tCANDIDATE\tLAST_ERROR\n",
        );
        let mut total = Counts::default();
        for ((host, port), c) in rows {
            let rate = c.hits as f64 / (c.hits + c.misses).max(1) as f64;
            let candidate = c.failed >= opts.min_failures
                && c.hits + c.misses >= opts.min_failures
                && c.hits > 0
                && rate >= opts.gateway_success_rate
                && c.ok * 5 < c.ok + c.failed;
            total.ok += c.ok;
            total.failed += c.failed;
            total.hits += c.hits;
            total.misses += c.misses;
            if c.failed == 0 {
                continue;
            }
            list.push_str(&format!(
                "{host}:{port}\t{}\t{}\t{}\t{}\t{:.1}%\t{candidate}\t{}\n",
                c.ok,
                c.failed,
                c.hits,
                c.misses,
                100.0 * rate,
                c.last
            ));
            if candidate {
                export.insert(host);
            }
        }
        match action {
            "list" => Ok(list),
            "stats" => Ok(format!(
                "window_hours={} direct_ok={} direct_failed={} gateway_ok={} gateway_failed={} candidates={}\n",
                opts.window_hours,
                total.ok,
                total.failed,
                total.hits,
                total.misses,
                export.len()
            )),
            "export" => Ok(export.into_iter().map(|h| format!("{h}\n")).collect()),
            _ => anyhow::bail!("usage: learn list|stats|export|clear"),
        }
    }
}

// A WebSocket upgrade precedes the router's TCP dial. Only payload confirms a reply.
pub(crate) struct Attempt {
    pub learning: Learning,
    pub domain: String,
    pub port: u16,
    pub error: &'static str,
    pub replied: bool,
}
impl Attempt {
    pub fn reply(&mut self) {
        if !self.replied {
            self.replied = true;
            tracing::info!(domain=%self.domain,port=self.port,reason=self.error,"gateway fallback returned data");
            self.learning
                .record(self.domain.clone(), self.port, Some(self.error), Some(true));
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.replied {
            tracing::debug!(domain=%self.domain,port=self.port,reason=self.error,"gateway fallback ended without data");
            self.learning.record(
                std::mem::take(&mut self.domain),
                self.port,
                Some(self.error),
                Some(false),
            );
        }
    }
}

pub(crate) fn public_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && matches!(b, 18 | 19)))
        }
        std::net::IpAddr::V6(ip) => {
            ip.segments()[0] & 0xe000 == 0x2000 && ip.segments()[..2] != [0x2001, 0xdb8]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Options {
        Options {
            enabled: true,
            file: std::env::temp_dir().join(format!(
                "ws2tcp-learning-{name}-{}.json",
                std::process::id()
            )),
            ..Options::default()
        }
    }

    #[test]
    fn excludes_local_names_ips_and_malformed_domains() {
        for host in [
            "localhost",
            "db",
            "db.lan",
            "gw.internal",
            "router.home.arpa",
            "x.local",
            "127.0.0.1",
            "127.1",
            "::1",
            "a..com",
            "a\nb.com",
            "a#b.test",
        ] {
            assert_eq!(domain(host), None, "{host}");
        }
        assert_eq!(domain("Mixed.Example.").as_deref(), Some("mixed.example"));
        for addr in [
            "127.0.0.1",
            "::ffff:192.168.1.1",
            "::1",
            "fe80::1",
            "10.2.3.4",
            "198.18.0.1",
            "100.64.1.1",
            "fd00::1",
        ] {
            assert!(!public_ip(addr.parse().unwrap()), "{addr}");
        }
        assert!(public_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn thresholds_and_ports_survive_restart() {
        let opts = fixture("thresholds");
        let path = opts.file.clone();
        let learning = opts.open(None).unwrap().unwrap();
        let add =
            |port, success| learning.record("a.example".into(), port, Some("dns"), Some(success));
        add(443, true);
        add(443, true);
        add(80, true);
        assert_eq!(learning.report("export").unwrap(), "");
        add(443, true);
        assert_eq!(learning.report("export").unwrap(), "a.example\n");
        add(443, false);
        assert_eq!(learning.report("export").unwrap(), "");
        add(443, true);
        assert_eq!(learning.report("export").unwrap(), "a.example\n");
        drop(learning);
        let restored = fixture("thresholds").open(None).unwrap().unwrap();
        assert_eq!(restored.report("export").unwrap(), "a.example\n");
        restored.record("a.example".into(), 443, None, None);
        restored.record("a.example".into(), 443, None, None);
        assert_eq!(restored.report("export").unwrap(), "");
        restored.report("clear").unwrap();
        drop(restored);
        assert_eq!(fs::read_to_string(&path).unwrap(), "[]");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn upgrade_alone_is_not_a_success_and_replies_count_once() {
        let opts = fixture("replies");
        let path = opts.file.clone();
        let learning = opts.open(None).unwrap().unwrap();
        let attempt = || Attempt {
            learning: learning.clone(),
            domain: "demo.example".into(),
            port: 443,
            error: "timeout",
            replied: false,
        };
        drop(attempt());
        let mut a = attempt();
        a.reply();
        a.reply();
        drop(a);
        assert!(
            learning
                .report("stats")
                .unwrap()
                .contains("direct_failed=2 gateway_ok=1 gateway_failed=1")
        );
        drop(learning);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn disabled_by_default_and_requires_valid_thresholds() {
        assert!(Options::default().open(None).unwrap().is_none());
        assert!(
            Options {
                enabled: true,
                window_hours: 25,
                expire_days: 1,
                ..Options::default()
            }
            .open(None)
            .is_err()
        );
    }
}
