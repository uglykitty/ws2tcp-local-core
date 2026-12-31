use super::fake::{self, Pool};
use crate::DnsFamily;
use crate::dns::{self, WAIT};
use crate::routing_rules::RoutingRules;
use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{DNSClass, RData, RecordType},
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

#[derive(Clone)]
pub(super) struct Resolver {
    pub(super) family: DnsFamily,
    pub(super) upstream: SocketAddr,
    pub(super) pool: Option<Arc<Mutex<Pool>>>,
}

impl Resolver {
    pub fn new(
        upstream: SocketAddr,
        fake_ip: bool,
        address: Ipv4Addr,
        address6: Ipv6Addr,
    ) -> Result<Self> {
        let ip = upstream.ip().to_canonical();
        ensure!(
            upstream.port() != 0
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != address
                && ip != address6
                && !(fake_ip && fake::contains(ip)),
            "invalid TUN DNS upstream"
        );
        Ok(Self {
            family: DnsFamily::Dual,
            upstream,
            pool: fake_ip.then(|| Arc::new(Mutex::new(Pool::new(address, address6)))),
        })
    }

    pub fn lease(&self, dst: SocketAddr) -> Result<Option<Arc<str>>> {
        if let Some(pool) = &self.pool
            && fake::contains(dst.ip())
        {
            return Ok(Some(
                pool.lock()
                    .unwrap()
                    .lookup(dst.ip())
                    .context("unmapped Fake-IP")?,
            ));
        }
        Ok(None)
    }

    pub async fn answer(&self, request: &[u8], tcp: bool, rules: &RoutingRules) -> Result<Vec<u8>> {
        let start = Instant::now();
        let mut source = "upstream";
        let result = async {
            ensure!(dns::query(request), "invalid DNS query");
            if let Some(reply) = filtered_answer(self.family, request)? {
                source = "dns-family";
                return Ok(reply);
            }
            if let Some(pool) = &self.pool
                && let Some(reply) = pool
                    .lock()
                    .unwrap()
                    .answer(request, |host| rules.should_proxy_host(host))?
            {
                source = "fake-ip";
                return Ok(reply);
            }
            timeout(WAIT, async {
                if tcp {
                    dns::exchange_tcp(self.upstream, request).await
                } else {
                    dns::exchange_udp(self.upstream, request).await
                }
            })
            .await
            .context("DNS upstream timeout")?
        }
        .await;
        let transport = if tcp { "TCP" } else { "UDP" };
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match &result {
            Ok(reply) => tracing::info!(
                transport,
                source,
                elapsed_ms,
                "DNS {}",
                response_summary(reply)
            ),
            Err(err) => {
                let query = Message::from_vec(request).ok();
                let question = query.as_ref().and_then(|q| q.queries().first());
                tracing::warn!(transport, elapsed_ms, error = %err, "DNS {} {}",
                    question.map(|q| q.name().to_ascii()).unwrap_or_default(),
                    question.map(|q| q.query_type().to_string()).unwrap_or_default());
            }
        }
        result
    }

    pub async fn tcp(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        rules: &RoutingRules,
    ) -> Result<()> {
        loop {
            let request = timeout(Duration::from_secs(30), dns::read_frame(&mut stream)).await??;
            let reply = self.answer(&request, true, rules).await?;
            timeout(WAIT, dns::write_frame(&mut stream, &reply)).await??;
        }
    }
}

// Keep arbitrary TXT data and raw packets out of the GUI log.
// Return NODATA before allocating a lease or forwarding a blocked question.
// Preserve the original question so clients can still ask for the other family.
fn filtered_answer(family: DnsFamily, wire: &[u8]) -> Result<Option<Vec<u8>>> {
    let blocked = match family {
        DnsFamily::Dual => return Ok(None),
        DnsFamily::Ipv4 => RecordType::AAAA,
        DnsFamily::Ipv6 => RecordType::A,
    };
    let query = Message::from_vec(wire)?;
    ensure!(
        query.message_type() == MessageType::Query
            && query.op_code() == OpCode::Query
            && query.queries().len() == 1,
        "expected one DNS question"
    );
    let q = &query.queries()[0];
    if q.query_class() != DNSClass::IN || q.query_type() != blocked {
        return Ok(None);
    }
    let mut reply = Message::new();
    reply
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(query.recursion_desired())
        .set_recursion_available(true)
        .add_query(q.clone());
    Ok(Some(reply.to_vec()?))
}

fn response_summary(wire: &[u8]) -> String {
    let Ok(reply) = Message::from_vec(wire) else {
        return "unparseable response".into();
    };
    let Some(q) = reply.queries().first() else {
        return format!("status={}", reply.response_code());
    };
    let mut ips = reply
        .answers()
        .iter()
        .filter_map(|record| match record.data()? {
            RData::A(ip) => Some(ip.0.to_string()),
            RData::AAAA(ip) => Some(ip.0.to_string()),
            _ => None,
        });
    let mut addresses = ips.by_ref().take(8).collect::<Vec<_>>().join(",");
    if ips.next().is_some() {
        addresses.push_str(",...");
    }
    if addresses.is_empty() {
        addresses.push('-');
    }
    format!(
        "{} {} status={} addresses={}",
        q.name().to_ascii(),
        q.query_type(),
        reply.response_code(),
        addresses
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Query, ResponseCode},
        rr::{
            Name, Record, RecordType,
            rdata::{A, AAAA, TXT},
        },
    };

    #[test]
    fn family_filter_returns_nodata_only_for_disabled_questions() {
        for family in [DnsFamily::Dual, DnsFamily::Ipv4, DnsFamily::Ipv6] {
            for kind in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::TXT,
                RecordType::PTR,
            ] {
                let mut request = Message::new();
                request
                    .set_id(123)
                    .set_recursion_desired(true)
                    .add_query(Query::query(
                        Name::from_ascii("example.org.").unwrap(),
                        kind,
                    ));
                let answer = filtered_answer(family, &request.to_vec().unwrap()).unwrap();
                let blocked = matches!(
                    (family, kind),
                    (DnsFamily::Ipv4, RecordType::AAAA) | (DnsFamily::Ipv6, RecordType::A)
                );
                assert_eq!(answer.is_some(), blocked);
                if let Some(wire) = answer {
                    let reply = Message::from_vec(&wire).unwrap();
                    assert_eq!(reply.id(), 123);
                    assert_eq!(reply.queries(), request.queries());
                    assert_eq!(reply.message_type(), MessageType::Response);
                    assert_eq!(reply.response_code(), ResponseCode::NoError);
                    assert!(
                        reply.answers().is_empty()
                            && reply.recursion_desired()
                            && reply.recursion_available()
                    );
                }
            }
        }
    }

    #[test]
    fn logs_addresses_and_status_without_txt_contents() {
        let mut reply = Message::new();
        let name = Name::from_ascii("example.com.").unwrap();
        reply.add_query(Query::query(name.clone(), RecordType::A));
        for data in [
            RData::A(A(Ipv4Addr::LOCALHOST)),
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
            RData::TXT(TXT::new(vec!["private".into()])),
        ] {
            reply.add_answer(Record::from_rdata(name.clone(), 60, data));
        }
        let text = response_summary(&reply.to_vec().unwrap());
        assert!(text.contains("example.com. A") && text.contains("127.0.0.1,::1"));
        assert!(!text.contains("private"));
        reply.take_answers();
        reply.set_response_code(ResponseCode::NXDomain);
        let text = response_summary(&reply.to_vec().unwrap());
        assert!(text.contains("addresses=-"));
        assert!(text.contains(&ResponseCode::NXDomain.to_string()));
    }
}
