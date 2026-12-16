use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tdns_authority::{MAX_BYTES, Snapshot, Store};
use tdns_engine::Lookup;
use tdns_transport::Ingress;
use tdns_wire::datagram::Datagram;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::{JoinSet, spawn_blocking};

pub(crate) enum Authority {
    Disabled,
    Static(Snapshot),
    Durable(Arc<Store>),
}

impl Lookup for Authority {
    async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
        match self {
            Self::Disabled => None,
            Self::Static(snapshot) => snapshot.answer(query),
            Self::Durable(store) => store.snapshot().answer(query),
        }
    }
}

fn read(path: &Path, state: Option<&Path>) -> io::Result<Vec<u8>> {
    let path = path.canonicalize()?;
    if state.is_some_and(|dir| path.starts_with(dir)) || !path.is_file() {
        return Err(io::Error::other(
            "expected a regular authority input outside the state directory",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn load(
    config: Option<PathBuf>,
    state: Option<PathBuf>,
    listening: bool,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
) -> io::Result<Authority> {
    if config.is_none() && state.is_none() {
        return Ok(Authority::Disabled);
    }
    if !listening {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority configuration requires a DNS listener",
        ));
    }
    let Some(dir) = state else {
        let path = config.ok_or_else(|| io::Error::other("missing authority input"))?;
        return Ok(Authority::Static(Snapshot::parse(&read(&path, None)?)?));
    };
    let store = Arc::new(Store::open(&dir)?);
    if let Some(path) = config {
        let dir = dir.canonicalize()?;
        store.publish(&read(&path, Some(&dir))?)?;
        let mut reload = signal(SignalKind::hangup())?;
        let active = Arc::clone(&store);
        services.spawn(async move {
            let shutdown = crate::wait_for_shutdown(stop);
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown => return Ok(()),
                    event = reload.recv() => {
                        if event.is_none() {return Err(io::Error::other("lost authority reload signal"));}
                    }
                }
                // One blocking writer at a time. Shutdown joins a publication already in progress.
                let store = Arc::clone(&active);
                let source = path.clone();
                let state = dir.clone();
                match spawn_blocking(move || store.publish(&read(&source, Some(&state))?)).await? {
                    Ok(()) => eprintln!("tdnsd: authority published {}",active.snapshot().generation()),
                    Err(error) => eprintln!("tdnsd: authority reload failed: {error}"),
                }
            }
        });
    } else if store.snapshot().generation() == 0 {
        return Err(io::Error::other(
            "authority state has no committed generation",
        ));
    }
    Ok(Authority::Durable(store))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, RecordType, rdata::A};
    use tdns_engine::{Dispatcher, ForwardRoute, Resolve};
    use tdns_transport::{ClientRequest, Ingress, Transport};
    use tdns_wire::datagram::Datagram;
    use tokio::time::Instant;

    use super::{Authority, Snapshot};

    const CONTROL: &str = "outside.example.com.";

    struct Counter<'a>(&'a AtomicUsize);

    impl Resolve for Counter<'_> {
        async fn resolve(
            &self,
            request: &Datagram,
            _: Ingress,
            _: Option<ForwardRoute<'_>>,
        ) -> Option<Datagram> {
            self.0.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                request.single_question().unwrap().0,
                &Name::from_ascii(CONTROL).unwrap()
            );
            Some(request.reply(ResponseCode::NoError, true, 1232))
        }
    }

    #[tokio::test]
    async fn q011_native_authority_bypasses_resolver_in_both_views() {
        let snapshot = Snapshot::parse(br#"{"generation":1,"zones":[{
            "origin":"lab.example.com.","primary":"ns.lab.example.com.","serial":1,
            "records":[
                {"name":"ns.lab.example.com.","type":"A","value":"192.0.2.1","ttl":60},
                {"name":"child.lab.example.com.","type":"NS","value":"ns.child.lab.example.com.","ttl":60}
            ]
        }]}"#).unwrap();
        let calls = AtomicUsize::new(0);
        let dispatcher = Dispatcher::new(
            Authority::Static(snapshot),
            Counter(&calls),
            |ingress| ingress.peer.ip() == Ipv4Addr::LOCALHOST,
            1232,
        )
        .unwrap();

        for (peer, allowed) in [("127.0.0.1:53001", true), ("127.0.0.2:53001", false)] {
            for rd in [false, true] {
                let dispatch = async |owner: &str, kind: RecordType| {
                    let ingress = Ingress {
                        proxy_peer: None,
                        listener: "127.0.0.1:53".parse().unwrap(),
                        peer: peer.parse().unwrap(),
                        transport: Transport::Udp,
                        deadline: Instant::now() + Duration::from_secs(2),
                    };
                    let mut msg = Message::new(55, MessageType::Query, OpCode::Query);
                    msg.metadata.recursion_desired = rd;
                    msg.add_query(Query::query(Name::from_ascii(owner).unwrap(), kind));
                    let query = ClientRequest::new(ingress, msg.to_vec().unwrap());
                    let reply =
                        Message::from_vec(&dispatcher.dispatch(query).await.unwrap()).unwrap();
                    assert_eq!(reply.queries, msg.queries);
                    assert_eq!(reply.metadata.recursion_desired, rd);
                    assert_eq!(reply.metadata.recursion_available, allowed);
                    reply
                };

                let local = dispatch("ns.lab.example.com.", RecordType::A).await;
                assert!(local.metadata.authoritative);
                assert_eq!(local.metadata.response_code, ResponseCode::NoError);
                assert_eq!(local.answers[0].data, RData::A(A::new(192, 0, 2, 1)));

                let negative = dispatch("missing.lab.example.com.", RecordType::A).await;
                assert!(negative.metadata.authoritative);
                assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
                assert_eq!(negative.authorities[0].record_type(), RecordType::SOA);

                let delegated = "www.child.lab.example.com.";
                let referral = dispatch(delegated, RecordType::A).await;
                assert!(!referral.metadata.authoritative && !referral.metadata.truncation);
                assert_eq!(referral.authorities[0].record_type(), RecordType::NS);
                let any = dispatch(delegated, RecordType::ANY).await;
                assert!(!any.metadata.authoritative && any.metadata.truncation);
                assert_eq!(any.metadata.response_code, ResponseCode::NoError);
                assert_eq!(calls.load(Ordering::Relaxed), 0);

                let control = dispatch(CONTROL, RecordType::A).await;
                let recurse = allowed && rd;
                assert_eq!(calls.swap(0, Ordering::Relaxed), usize::from(recurse));
                assert_eq!(
                    control.metadata.response_code,
                    if recurse {
                        ResponseCode::NoError
                    } else {
                        ResponseCode::Refused
                    }
                );
            }
        }
    }
}
