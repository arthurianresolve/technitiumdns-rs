//! S06. Observe the actual resolver state behind a dispatcher while publishing
//! a native primary. The daemon replay checks the separate zero-queue case.
use super::*;
use crate::Service;
use tdns_authority::Store;
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, LookupResult, Resolve, SilentDrop};
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::Datagram;

const HOST: &str = "host.lab.example.com.";
const ACTIVE: &str = "active.prime.example.com.";
const OTHER: &str = "other.prime.example.com.";
const WARM: &str = "warm.prime.example.com.";

struct Primary(Arc<Store>);

impl Lookup for Primary {
    async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
        self.0.snapshot().answer(query)
    }
    async fn lookup_route(&self, query: &Datagram, _: Ingress, ra: bool) -> LookupResult {
        self.0.snapshot().lookup(query, ra)
    }
}

struct Observed {
    service: Arc<Service>,
    entries: Arc<Mutex<Vec<u16>>>,
}

impl Resolve for Observed {
    async fn resolve(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        panic!("dispatcher must use resolve_or_drop")
    }

    async fn resolve_or_drop(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Result<Option<Datagram>, SilentDrop> {
        self.entries.lock().unwrap().push(request.id());
        self.service.resolve_or_drop(request, ingress, route).await
    }
}

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn publish(store: &Store, generation: u64, address: &str) {
    let candidate = json!({"generation":generation, "zones":[{
        "origin":"lab.example.com.", "serial":generation, "primary":"ns.lab.example.com.",
        "records":[{"name":HOST,"type":"A","value":address,"ttl":60}]
    }]});
    store.publish(candidate.to_string().as_bytes()).unwrap();
    assert_eq!(store.snapshot().generation(), generation);
}

fn check(bytes: Option<Vec<u8>>, id: u16, address: u8, local: bool) {
    let reply = Message::from_vec(&bytes.unwrap()).unwrap();
    assert_eq!(reply.metadata.id, id);
    assert_eq!(reply.metadata.authoritative, local);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        reply.answers[0].data,
        RData::A(A([192, 0, 2, address].into()))
    );
}

#[tokio::test]
async fn native_publication_at_capacity_keeps_workers_and_waiters_independent() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "tdns-admission-{}-{}",
        std::process::id(),
        socket.local_addr().unwrap().port()
    ));
    std::fs::create_dir(&dir).unwrap();
    let scratch = Scratch(dir);
    let store = Arc::new(Store::open(&scratch.0).unwrap());
    publish(&store, 1, "192.0.2.2");

    let target = json!({"address":socket.local_addr().unwrap(),"mode":"udp","validate":false});
    let config = json!({
        "views":[{"clients":"127.0.0.1/32","default":target},
                 {"clients":"127.0.0.2/32","default":target}],
        "limits":{"workers":1,"queue":1,"waiters":4}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let entries = Arc::new(Mutex::new(Vec::new()));
    let resolver = Observed {
        service: service.clone(),
        entries: entries.clone(),
    };
    let dispatcher =
        Arc::new(Dispatcher::new(Primary(store.clone()), resolver, |_| true, 1232).unwrap());
    let ask = |id, ip, name: &str, transport| {
        let engine = dispatcher.clone();
        let ingress = Ingress {
            peer: ([127, 0, 0, ip], 53001).into(),
            proxy_peer: None,
            listener: ([127, 0, 0, 1], 53).into(),
            transport,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let mut query = Message::query();
        query.metadata.id = id;
        query.metadata.recursion_desired = true;
        query.add_query(key(name).query);
        let request = ClientRequest::new(ingress, query.to_vec().unwrap());
        tokio::spawn(async move { engine.dispatch(request).await })
    };
    let pool = &service.pool;
    use Transport::{Tcp, Udp};
    let warm = ask(1, 1, WARM, Udp);
    release(&socket, held(&socket).await).await;
    check(warm.await.unwrap(), 1, 1, false);
    let leader = ask(2, 1, ACTIVE, Udp);
    let blocked = held(&socket).await;
    assert_eq!(blocked.0.queries, [key(ACTIVE).query]);
    let queued = ask(3, 1, "queued.prime.example.com.", Udp);
    wait_for(pool, 2, 2).await;
    let joined = ask(4, 1, ACTIVE, Tcp);
    wait_for(pool, 2, 3).await;
    assert_eq!(pool.workers.available_permits(), 0);
    // One free waiter, but neither a different view nor a new name can join.
    assert!(ask(5, 2, ACTIVE, Udp).await.unwrap().is_none());
    assert!(ask(6, 1, OTHER, Udp).await.unwrap().is_none());
    let cancelled = ask(7, 1, ACTIVE, Tcp);
    wait_for(pool, 2, 4).await;
    assert!(ask(8, 1, ACTIVE, Udp).await.unwrap().is_none());
    check(ask(9, 1, WARM, Udp).await.unwrap(), 9, 1, false);

    let before = entries.lock().unwrap().clone();
    assert!(before.contains(&9));
    check(ask(10, 1, HOST, Udp).await.unwrap(), 10, 2, true);
    check(ask(11, 2, HOST, Tcp).await.unwrap(), 11, 2, true);
    publish(&store, 2, "192.0.2.3");
    check(ask(12, 1, HOST, Udp).await.unwrap(), 12, 3, true);
    check(ask(13, 2, HOST, Tcp).await.unwrap(), 13, 3, true);
    assert_eq!(*entries.lock().unwrap(), before);
    wait_for(pool, 2, 4).await;
    assert_eq!(pool.workers.available_permits(), 0);
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    wait_for(pool, 2, 3).await;
    check(ask(14, 1, HOST, Tcp).await.unwrap(), 14, 3, true);
    assert_eq!(*entries.lock().unwrap(), before);

    release(&socket, blocked).await;
    check(leader.await.unwrap(), 2, 1, false);
    check(joined.await.unwrap(), 4, 1, false);
    let next = held(&socket).await;
    assert_eq!(next.0.queries, [key("queued.prime.example.com.").query]);
    release(&socket, next).await;
    check(queued.await.unwrap(), 3, 1, false);
    wait_for(pool, 0, 0).await;
    for (id, view, name) in [(15, 2, ACTIVE), (16, 1, OTHER)] {
        let retry = ask(id, view, name, Udp);
        let pending = held(&socket).await;
        assert_eq!(pending.0.queries, [key(name).query]);
        release(&socket, pending).await;
        check(retry.await.unwrap(), id, 1, false);
        wait_for(pool, 0, 0).await;
    }
    assert_eq!(pool.workers.available_permits(), 1);
    check(ask(17, 2, HOST, Udp).await.unwrap(), 17, 3, true);
    assert_eq!(
        *entries.lock().unwrap(),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16]
    );
}
