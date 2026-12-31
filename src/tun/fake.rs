//! Dual-stack DNS synthesis. A live flow retains its name lease until the flow exits.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::FakeIpFamily;
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA, PTR},
    },
};

pub(super) const BASE: u32 = 0xc6120000;
pub(super) const DNS_PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const SIZE: u32 = 1 << 17;
const TTL: u32 = 60;
const RETENTION: Duration = Duration::from_secs(600);

#[cfg(target_os = "linux")]
pub(super) const PREFIX6: &str = "fd53:7773:3274::/111";
pub(super) const BASE6: u128 = Ipv6Addr::new(0xfd53, 0x7773, 0x3274, 0, 0, 0, 0, 0).to_bits();

// Both families use the same 17-bit index so a domain has one lease.
fn key(ip: IpAddr) -> Option<Ipv4Addr> {
    let offset = match ip.to_canonical() {
        IpAddr::V4(ip) => u128::from(u32::from(ip).wrapping_sub(BASE)),
        IpAddr::V6(ip) => u128::from(ip).wrapping_sub(BASE6),
    };
    (offset < u128::from(SIZE)).then(|| Ipv4Addr::from(BASE + offset as u32))
}

fn paired(ip: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(BASE6 + u128::from(u32::from(ip) - BASE))
}

pub(super) fn contains(ip: IpAddr) -> bool {
    key(ip).is_some()
}

struct Lease {
    name: Arc<str>,
    until: Instant,
}

pub(super) struct Pool {
    pub(super) family: FakeIpFamily,
    interface: Ipv4Addr,
    interface6: Ipv6Addr,
    pub(super) transport_hosts: Vec<String>,
    next: u32,
    by_name: HashMap<String, Ipv4Addr>,
    leases: HashMap<Ipv4Addr, Lease>,
}

impl Pool {
    pub fn new(interface: Ipv4Addr, interface6: Ipv6Addr) -> Self {
        Self {
            family: FakeIpFamily::Dual,
            interface,
            interface6,
            transport_hosts: Vec::new(),
            next: rand::random_range(1..SIZE - 1),
            by_name: HashMap::new(),
            leases: HashMap::new(),
        }
    }

    fn allocate(&mut self, name: &str, now: Instant) -> Option<Ipv4Addr> {
        if let Some(&ip) = self.by_name.get(name) {
            self.leases.get_mut(&ip)?.until = now + RETENTION;
            return Some(ip);
        }
        for _ in 1..SIZE - 1 {
            let ip = Ipv4Addr::from(BASE + self.next);
            self.next = self.next % (SIZE - 2) + 1;
            if ip == DNS_PEER {
                continue;
            }
            if ip == self.interface || paired(ip) == self.interface6 {
                continue;
            }
            if let Some(old) = self.leases.get(&ip) {
                if old.until > now || Arc::strong_count(&old.name) > 1 {
                    continue;
                }
                self.by_name.remove(old.name.as_ref());
            }
            self.by_name.insert(name.to_owned(), ip);
            self.leases.insert(
                ip,
                Lease {
                    name: Arc::from(name),
                    until: now + RETENTION,
                },
            );
            return Some(ip);
        }
        None
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Arc<str>> {
        let ip = key(ip)?;
        let lease = self.leases.get(&ip)?;
        (lease.until > Instant::now() || Arc::strong_count(&lease.name) > 1)
            .then(|| lease.name.clone())
    }

    pub fn answer(
        &mut self,
        data: &[u8],
        should_proxy: impl FnOnce(&str) -> bool,
    ) -> Result<Option<Vec<u8>>> {
        let request = Message::from_vec(data)?;
        ensure!(
            request.message_type() == MessageType::Query
                && request.op_code() == OpCode::Query
                && request.queries().len() == 1,
            "expected one DNS question"
        );
        let q = &request.queries()[0];
        let name = q.name();
        let host = name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
        if q.query_class() != DNSClass::IN
            || self.transport_hosts.contains(&host)
            || name.is_localhost()
            || !host.contains('.')
            || host.ends_with(".local")
            || host.ends_with(".lan")
            || host.ends_with(".home.arpa")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            return Ok(None);
        }
        // Reverse lookups use the existing lease, not the current domain rules.
        if q.query_type() != RecordType::PTR && !should_proxy(&host) {
            return Ok(None);
        }
        let mut reply = Message::new();
        reply
            .set_message_type(MessageType::Response)
            .set_id(request.id())
            .set_recursion_desired(request.recursion_desired())
            .set_recursion_available(true)
            .add_query(q.clone());
        let answer = match q.query_type() {
            // Only synthetic names get NODATA. Do not allocate or refresh a
            // lease for an address family the client cannot route.
            RecordType::A if self.family == FakeIpFamily::Ipv6 => None,
            RecordType::AAAA if self.family == FakeIpFamily::Ipv4 => None,
            RecordType::A | RecordType::AAAA => match self.allocate(&host, Instant::now()) {
                Some(ip) if q.query_type() == RecordType::AAAA => {
                    Some(RData::AAAA(AAAA(paired(ip))))
                }
                Some(ip) => Some(RData::A(A(ip))),
                None => {
                    reply.set_response_code(ResponseCode::ServFail);
                    None
                }
            },
            RecordType::HTTPS | RecordType::SVCB => None,
            RecordType::PTR => {
                let Ok(net) = name.parse_arpa_name() else {
                    return Ok(None);
                };
                if net.prefix_len() != if net.addr().is_ipv4() { 32 } else { 128 }
                    || !contains(net.addr())
                {
                    return Ok(None);
                }
                match self.lookup(net.addr()) {
                    Some(name) => Some(RData::PTR(PTR(Name::from_ascii(&*name)?))),
                    None => {
                        reply.set_response_code(ResponseCode::NXDomain);
                        None
                    }
                }
            }
            _ => return Ok(None),
        };
        if let Some(data) = answer {
            reply.add_answer(Record::from_rdata(name.clone(), TTL, data));
        }
        Ok(Some(reply.to_vec()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;

    fn ask(pool: &mut Pool, name: &str, kind: RecordType) -> Option<Message> {
        let mut query = Message::new();
        query
            .set_id(921)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        let wire = pool.answer(&query.to_vec().unwrap(), |_| true).unwrap()?;
        let reply = Message::from_vec(&wire).unwrap();
        assert_eq!(reply.id(), 921);
        assert_eq!(reply.queries(), query.queries());
        Some(reply)
    }

    #[test]
    fn active_lease_survives_expiry_then_recycles_both_indexes() {
        let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
        pool.next = 1;
        let now = Instant::now();
        let ip = pool.allocate("first.test", now).unwrap();
        assert_eq!(ip, Ipv4Addr::from(BASE + 3));
        let active = pool.lookup(ip.into()).unwrap();
        pool.next = 2;
        let later = now + RETENTION + Duration::from_secs(1);
        assert_ne!(pool.allocate("second.test", later), Some(ip));
        drop(active);
        pool.next = 2;
        assert_eq!(pool.allocate("third.test", later), Some(ip));
        assert!(!pool.by_name.contains_key("first.test"));
        assert_eq!(pool.lookup(ip.into()).as_deref(), Some("third.test"));
    }

    #[test]
    fn family_limits_only_synthetic_answers_without_allocating_blocked_leases() {
        for family in [FakeIpFamily::Dual, FakeIpFamily::Ipv4, FakeIpFamily::Ipv6] {
            for kind in [RecordType::A, RecordType::AAAA] {
                let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
                pool.family = family;
                let mut query = Message::new();
                query
                    .set_id(42)
                    .set_recursion_desired(true)
                    .add_query(Query::query(
                        Name::from_ascii("example.org.").unwrap(),
                        kind,
                    ));
                let wire = query.to_vec().unwrap();
                assert!(pool.answer(&wire, |_| false).unwrap().is_none());
                let answer = pool.answer(&wire, |_| true).unwrap().unwrap();
                let reply = Message::from_vec(&answer).unwrap();
                assert_eq!(reply.id(), 42);
                assert_eq!(reply.queries(), query.queries());
                assert_eq!(reply.response_code(), ResponseCode::NoError);
                assert!(reply.recursion_desired() && reply.recursion_available());
                let blocked = matches!(
                    (family, kind),
                    (FakeIpFamily::Ipv4, RecordType::AAAA) | (FakeIpFamily::Ipv6, RecordType::A)
                );
                assert_eq!(reply.answers().is_empty(), blocked);
                assert_eq!(pool.leases.is_empty(), blocked);
                if !blocked {
                    assert_eq!(reply.answers()[0].record_type(), kind);
                }
            }
        }
    }

    #[test]
    fn auto_only_synthesizes_matching_names() {
        let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
        for kind in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
        ] {
            for (name, proxy) in [("WWW.Baidu.com.", false), ("Proxy.Test.", true)] {
                let mut query = Message::new();
                query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
                let answer = pool
                    .answer(&query.to_vec().unwrap(), |host| host == "proxy.test")
                    .unwrap();
                assert_eq!(answer.is_some(), proxy);
            }
        }
        assert_eq!(pool.leases.len(), 1);
        assert!(!pool.by_name.contains_key("www.baidu.com"));
    }

    #[test]
    fn transport_names_are_forwarded_without_synthesis() {
        let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
        pool.transport_hosts.push("gateway.test".into());
        for ty in [RecordType::A, RecordType::AAAA] {
            assert!(ask(&mut pool, "Gateway.Test.", ty).is_none());
            assert!(ask(&mut pool, "other.test.", ty).is_some());
        }
    }

    #[test]
    fn stable_addresses_and_reverse_queries() {
        let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
        let reply = ask(&mut pool, "One.Test.", RecordType::A).unwrap();
        let Some(RData::A(A(ip))) = reply.answers()[0].data() else {
            panic!()
        };
        assert!(contains((*ip).into()));
        ask(&mut pool, "one.test", RecordType::A).unwrap();
        assert_eq!(pool.leases.len(), 1);
        let reply6 = ask(&mut pool, "one.test", RecordType::AAAA).unwrap();
        let Some(RData::AAAA(AAAA(ip6))) = reply6.answers()[0].data() else {
            panic!()
        };
        assert_eq!(*ip6, paired(*ip));
        let ptr6 = ask(&mut pool, &Name::from(*ip6).to_ascii(), RecordType::PTR).unwrap();
        assert_eq!(ptr6.answers()[0].data().unwrap().to_string(), "one.test.");
        let reverse = Name::from(*ip).to_ascii();
        let ptr = ask(&mut pool, &reverse, RecordType::PTR).unwrap();
        assert_eq!(ptr.answers()[0].data().unwrap().to_string(), "one.test.");
        let missing = ask(&mut pool, "0.0.18.198.in-addr.arpa.", RecordType::PTR).unwrap();
        assert_eq!(missing.response_code(), ResponseCode::NXDomain);
    }

    #[test]
    fn suppress_hints_forward_local_names_and_reject_malformed_queries() {
        let mut pool = Pool::new(Ipv4Addr::from(BASE + 1), super::super::DEFAULT_V6);
        for kind in [RecordType::HTTPS, RecordType::SVCB] {
            let reply = ask(&mut pool, "one.test.", kind).unwrap();
            assert!(reply.answers().is_empty());
            assert_eq!(reply.response_code(), ResponseCode::NoError);
        }
        for name in ["printer.local.", "nas.lan.", "localhost.", "printer."] {
            assert!(ask(&mut pool, name, RecordType::A).is_none());
        }
        assert!(pool.answer(&[0; 12], |_| true).is_err());
        assert!(pool.leases.is_empty());
    }
}
