//! S06 replay of S05-ADMISSION-001/002 with a native primary.
//! The controlled peer blocks the only worker until both local answers arrive.
use super::*;
use serde_json::Value;
use std::fmt::Write as _;

const WARM: &str = "warm.prime.example.com.";
const ACTIVE: &str = "active.prime.example.com.";
const HOST: &str = "host.lab.example.com.";
const OTHER: &str = "other.prime.example.com.";
const EXTERNAL: A = A::new(192, 0, 2, 9);
const QUIET_MS: u64 = 100;

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(result, "{b:02x}").unwrap();
    }
    result
}

enum Client {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

struct Request {
    id: u16,
    owner: &'static str,
    wire: Vec<u8>,
    client: Client,
}

impl Request {
    fn send(server: &Daemon, id: u16, owner: &'static str, tcp: bool) -> Self {
        let mut msg = query(id, owner);
        msg.edns.as_mut().unwrap().set_max_payload(1232);
        let wire = msg.to_vec().unwrap();
        let client = if tcp {
            let mut socket = TcpStream::connect_timeout(&server.addr, WAIT).unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket
                .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
                .unwrap();
            socket.write_all(&wire).unwrap();
            Client::Tcp(socket)
        } else {
            Client::Udp(server.send_query(&msg))
        };
        Self {
            id,
            owner,
            wire,
            client,
        }
    }

    fn pending(&self) {
        let mut byte = [0];
        let error = match &self.client {
            Client::Tcp(socket) => {
                socket.set_nonblocking(true).unwrap();
                let error = socket.peek(&mut byte).unwrap_err();
                socket.set_nonblocking(false).unwrap();
                error
            }
            Client::Udp(socket) => {
                socket.set_nonblocking(true).unwrap();
                let error = socket.peek(&mut byte).unwrap_err();
                socket.set_nonblocking(false).unwrap();
                error
            }
        };
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }

    fn row(&self, reply: Option<&[u8]>, upstream: Option<Value>) -> Value {
        let case = if (45004..=45006).contains(&self.id) {
            "S05-ADMISSION-002"
        } else {
            "S05-ADMISSION-001"
        };
        let transport = match self.client {
            Client::Tcp(_) => "tcp",
            Client::Udp(_) => "udp",
        };
        json!({"id":self.id,"case_id":case,"transport":transport,
            "query_hex":hex(&self.wire),"response_hex":reply.map(hex),
            "upstream":upstream.into_iter().collect::<Vec<_>>()})
    }

    fn finish(mut self, upstream: Option<Value>) -> Value {
        let mut reply = [0; 4096];
        let size = match &mut self.client {
            Client::Tcp(socket) => {
                let mut len = [0; 2];
                socket.read_exact(&mut len).unwrap();
                let size = usize::from(u16::from_be_bytes(len));
                socket.read_exact(&mut reply[..size]).unwrap();
                size
            }
            Client::Udp(socket) => socket.recv(&mut reply).unwrap(),
        };
        let reply = &reply[..size];
        let local = self.owner == HOST;
        check(
            Message::from_vec(reply).unwrap(),
            self.id,
            self.owner,
            local,
            if local { LOCAL } else { EXTERNAL },
        );
        self.row(Some(reply), upstream)
    }
}

fn hold_peer(peer: &UdpSocket, owner: &str) -> (Vec<u8>, SocketAddr) {
    let mut request = vec![0; 4096];
    let (size, source) = peer.recv_from(&mut request).unwrap();
    request.truncate(size);
    assert!(source.ip().is_loopback());
    let msg = Message::from_vec(&request).unwrap();
    assert_eq!(msg.metadata.message_type, MessageType::Query);
    assert!(msg.metadata.recursion_desired);
    assert_eq!(msg.queries, query(0, owner).queries);
    (request, source)
}

fn answer(peer: &UdpSocket, (request, source): (Vec<u8>, SocketAddr)) -> Value {
    let mut msg = Message::from_vec(&request).unwrap();
    msg.metadata.message_type = MessageType::Response;
    msg.metadata.recursion_available = true;
    msg.edns = None;
    msg.add_answer(Record::from_rdata(
        msg.queries[0].name.clone(),
        60,
        RData::A(EXTERNAL),
    ));
    let reply = msg.to_vec().unwrap();
    peer.send_to(&reply, source).unwrap();
    json!({"peer":"default","query_hex":hex(&request),"response_hex":hex(&reply)})
}

fn no_peer_work(peer: &UdpSocket) {
    peer.set_read_timeout(Some(Duration::from_millis(QUIET_MS)))
        .unwrap();
    let err = peer.recv_from(&mut [0; 4096]).unwrap_err();
    assert!(matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut
    ));
    peer.set_read_timeout(Some(WAIT)).unwrap();
}

#[test]
fn native_primary_bypasses_held_worker_and_excluded_miss_recovers() {
    let f = Fixture::new();
    let manifest = json!({"generation":1, "zones":[{
        "origin":"lab.example.com.", "serial":100, "primary":"ns.lab.example.com.",
        "records":[{"name":HOST,"type":"A","value":"192.0.2.2","ttl":60}]
    }]});
    fs::write(f.dir.join("candidate.json"), manifest.to_string()).unwrap();
    let server = f.start(true);
    let peer = &f.peer;
    let cold = Request::send(&server, 45001, WARM, false);
    let cold = cold.finish(Some(answer(peer, hold_peer(peer, WARM))));
    let leader = Request::send(&server, 45002, ACTIVE, false);
    let held = hold_peer(peer, ACTIVE);
    let join = Request::send(&server, 45003, ACTIVE, true);
    let warm = Request::send(&server, 45004, WARM, false).finish(None);
    let local_udp = Request::send(&server, 45005, HOST, false).finish(None);
    let local_tcp = Request::send(&server, 45006, HOST, true).finish(None);
    let excluded = Request::send(&server, 45007, OTHER, false);
    no_peer_work(peer);
    leader.pending();
    join.pending();
    let pending = [leader.id, join.id];
    excluded.pending();

    let leader = leader.finish(Some(answer(peer, held)));
    let join = join.finish(None);
    no_peer_work(peer);
    excluded.pending();
    let retry = Request::send(&server, 45008, OTHER, false);
    let retry = retry.finish(Some(answer(peer, hold_peer(peer, OTHER))));
    no_peer_work(peer);
    excluded.pending();
    let report = json!({"quiet_ms":QUIET_MS, "pending_ids":pending, "steps":[
        cold,leader,join,warm,local_udp,local_tcp,excluded.row(None,None),retry
    ]});
    println!("S06-ADMISSION-OBS {report}");
}
