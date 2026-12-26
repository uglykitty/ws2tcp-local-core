use super::fake::{self, Pool};
use crate::dns::{self, WAIT};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

#[derive(Clone)]
pub(super) struct Resolver {
    pub(super) upstream: SocketAddr,
    pool: Option<Arc<Mutex<Pool>>>,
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

    pub async fn answer(&self, request: &[u8], tcp: bool) -> Result<Vec<u8>> {
        ensure!(dns::query(request), "invalid DNS query");
        if let Some(pool) = &self.pool
            && let Some(reply) = pool.lock().unwrap().answer(request)?
        {
            return Ok(reply);
        }
        timeout(WAIT, async {
            if tcp {
                dns::exchange_tcp(self.upstream, request).await
            } else {
                dns::exchange_udp(self.upstream, request).await
            }
        })
        .await?
    }

    pub async fn tcp(&self, mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
        loop {
            let request = timeout(Duration::from_secs(30), dns::read_frame(&mut stream)).await??;
            let reply = self.answer(&request, true).await?;
            timeout(WAIT, dns::write_frame(&mut stream, &reply)).await??;
        }
    }

    // Direct connections must never ask the intercepted resolver for a synthesized address.
    pub async fn real_ip(&self, host: &str, ipv6: bool) -> Result<IpAddr> {
        let kind = if ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        };
        timeout(WAIT, async {
            let mut name = Name::from_ascii(format!("{host}."))?;
            for _ in 0..8 {
                let mut request = Message::new();
                request
                    .set_id(rand::random())
                    .set_recursion_desired(true)
                    .add_query(Query::query(name.clone(), kind));
                let wire = request.to_vec()?;
                let mut reply = Message::from_vec(&dns::exchange_udp(self.upstream, &wire).await?)?;
                if reply.truncated() {
                    reply = Message::from_vec(&dns::exchange_tcp(self.upstream, &wire).await?)?;
                }
                ensure!(
                    reply.message_type() == MessageType::Response
                        && reply.queries() == request.queries()
                        && reply.response_code() == ResponseCode::NoError,
                    "invalid upstream DNS answer"
                );
                let original = name.clone();
                for rr in reply.answers() {
                    if rr.name() != &name {
                        continue;
                    }
                    match rr.data() {
                        Some(RData::A(ip)) if !ipv6 && !fake::contains(ip.0.into()) => {
                            return Ok(ip.0.into());
                        }
                        Some(RData::AAAA(ip))
                            if ipv6
                                && !fake::contains(ip.0.into())
                                && ip.0.to_ipv4_mapped().is_none() =>
                        {
                            return Ok(ip.0.into());
                        }
                        Some(RData::CNAME(alias)) => name = alias.0.clone(),
                        _ => {}
                    }
                }
                ensure!(name != original, "no real {kind} answer for {host}");
            }
            bail!("too many DNS aliases")
        })
        .await?
    }
}
