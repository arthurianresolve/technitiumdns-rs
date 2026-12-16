use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::Deserialize;
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_policy::forwarding::{
    AdGuardUpstreams, ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
};
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Inputs {
    network_group_map: BTreeMap<String, String>,
    forwarders: Vec<Forwarder>,
    narrow_rules: Vec<Rule>,
    snapshots: BTreeMap<String, Vec<Rule>>,
    queries: Vec<Case>,
    adguard: Option<AdGuardInput>,
}

#[derive(Deserialize)]
struct AdGuardInput {
    bodies: BTreeMap<String, String>,
    stages: BTreeMap<String, AdGuardStage>,
}

#[derive(Deserialize)]
struct AdGuardStage {
    reuse: bool,
    files: Vec<AdGuardFile>,
}

#[derive(Deserialize)]
struct AdGuardFile {
    file: String,
    body: String,
    validation: bool,
    encoding: Option<String>,
}

impl AdGuardFile {
    fn encode(&self, body: &str) -> Vec<u8> {
        let mut bytes = match self.encoding.as_deref() {
            None => return body.as_bytes().to_vec(),
            Some("utf8-bom") => return [&[0xef, 0xbb, 0xbf], body.as_bytes()].concat(),
            Some("utf16-le") => vec![0xff, 0xfe],
            Some("utf16-be") => vec![0xfe, 0xff],
            Some("utf32-le") => vec![0xff, 0xfe, 0, 0],
            Some("utf32-be") => vec![0, 0, 0xfe, 0xff],
            Some(other) => panic!("unknown fixture encoding {other}"),
        };
        let kind = self.encoding.as_ref().unwrap();
        let little_endian = kind.ends_with("-le");
        if kind.starts_with("utf16") {
            for unit in body.encode_utf16() {
                let encoded = if little_endian {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                };
                bytes.extend(encoded);
            }
        } else {
            for code in body.chars().map(u32::from) {
                let encoded = if little_endian {
                    code.to_le_bytes()
                } else {
                    code.to_be_bytes()
                };
                bytes.extend(encoded);
            }
        }
        bytes
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Forwarder {
    name: String,
    forwarder_protocol: Protocol,
    forwarder_addresses: Vec<String>,
    dnssec_validation: bool,
}

#[derive(Deserialize)]
struct Rule {
    domains: Vec<String>,
    forwarders: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    id: String,
    name: String,
    client: IpAddr,
    rd: bool,
    locally_served: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Https3,
}

impl From<Protocol> for ForwardTransport {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Udp => Self::Udp,
            Protocol::Tcp => Self::Tcp,
            Protocol::Tls => Self::Tls,
            Protocol::Https => Self::Https,
            Protocol::Quic => Self::Quic,
            Protocol::Https3 => Self::Https3,
        }
    }
}

impl From<ForwardTransport> for Protocol {
    fn from(value: ForwardTransport) -> Self {
        match value {
            ForwardTransport::Udp => Self::Udp,
            ForwardTransport::Tcp => Self::Tcp,
            ForwardTransport::Tls => Self::Tls,
            ForwardTransport::Https => Self::Https,
            ForwardTransport::Quic => Self::Quic,
            ForwardTransport::Https3 => Self::Https3,
        }
    }
}

impl Inputs {
    fn policy(&self, snapshot: &str) -> ForwardingPolicy {
        self.policy_with_files(snapshot, Vec::new())
    }

    fn policy_with_files(&self, snapshot: &str, files: Vec<AdGuardUpstreams>) -> ForwardingPolicy {
        let mut groups: Vec<_> = [
            ("primary", &self.snapshots[snapshot]),
            ("narrow", &self.narrow_rules),
        ]
        .into_iter()
        .map(|(name, rules)| ForwardGroup {
            name: name.into(),
            enabled: true,
            rules: rules.iter().map(|rule| self.compile(rule)).collect(),
            upstream_files: Vec::new(),
        })
        .collect();
        groups[0].upstream_files = files;
        let networks = self
            .network_group_map
            .iter()
            .map(|(network, group)| {
                (
                    network.parse().unwrap(),
                    groups
                        .iter()
                        .position(|entry| &entry.name == group)
                        .unwrap(),
                )
            })
            .collect();
        ForwardingPolicy::new(networks, groups).unwrap()
    }

    fn compile(&self, rule: &Rule) -> ForwardRule {
        let targets = rule
            .forwarders
            .iter()
            .flat_map(|name| {
                let forwarder = self
                    .forwarders
                    .iter()
                    .find(|forwarder| &forwarder.name == name)
                    .unwrap();
                forwarder
                    .forwarder_addresses
                    .iter()
                    .map(|endpoint| ForwardTarget {
                        transport: forwarder.forwarder_protocol.into(),
                        endpoint: endpoint.clone(),
                        validate_dnssec: forwarder.dnssec_validation,
                    })
            })
            .collect();
        ForwardRule::new(rule.domains.clone(), targets).unwrap()
    }
}

#[derive(Deserialize)]
struct Reference {
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
struct Observation {
    snapshot: String,
    id: String,
    #[serde(flatten)]
    route: Option<ObservedRoute>,
    local_checks: usize,
    public_ecs: bool,
    #[serde(default)]
    file_loads: Vec<FileLoad>,
}

#[derive(Deserialize)]
struct FileLoad {
    file: String,
    loaded: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct ObservedRoute {
    network: String,
    group: String,
    rule: String,
    routes: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct Target {
    protocol: Protocol,
    forwarder: String,
    validation: bool,
}

impl From<ForwardRoute<'_>> for ObservedRoute {
    fn from(route: ForwardRoute<'_>) -> Self {
        Self {
            network: route.network.to_string(),
            group: route.group.into(),
            rule: route.rule.to_string(),
            routes: route
                .targets
                .iter()
                .map(|target| Target {
                    protocol: target.transport.into(),
                    forwarder: target.endpoint.clone(),
                    validation: target.validate_dnssec,
                })
                .collect(),
        }
    }
}

struct Authority {
    locally_served: bool,
    local_checks: AtomicUsize,
}

impl Lookup for &Authority {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }

    fn serves_zone(&self, _: &Datagram, _: Ingress) -> bool {
        self.local_checks.fetch_add(1, Ordering::Relaxed);
        self.locally_served
    }
}

#[derive(Default)]
struct Resolver(Mutex<Vec<Option<ObservedRoute>>>);

impl Resolve for &Resolver {
    async fn resolve(
        &self,
        query: &Datagram,
        _: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.0.lock().unwrap().push(route.map(Into::into));
        Some(query.reply(ResponseCode::NoError, true, 1232))
    }
}

fn request(name: &str, client: IpAddr, rd: bool) -> ClientRequest {
    let mut query = Message::new(100, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = rd;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    ClientRequest::new(
        Ingress {
            peer: SocketAddr::new(client, 53000),
            proxy_peer: None,
            listener: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        },
        query.to_vec().unwrap(),
    )
}

#[tokio::test]
async fn q033_dispatch_passes_the_original_app_route_to_the_resolver() {
    let input: Inputs =
        serde_json::from_str(include_str!("../../../evidence/s04/forwarding-inputs.json")).unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-reference.json"
    ))
    .unwrap();
    assert_eq!(
        reference.observations.len(),
        input.snapshots.len() * input.queries.len()
    );
    for row in reference.observations {
        assert_forwarding_case(&input, &row, &row, input.policy(&row.snapshot)).await;
    }
}

#[tokio::test]
async fn q033_single_label_exact_route_is_independent_of_catch_all_order() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-single-label-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-single-label-reference.json"
    ))
    .unwrap();
    assert_eq!(
        reference.observations.len(),
        input.snapshots.len() * input.queries.len()
    );

    for row in &reference.observations {
        let exact_first = reference
            .observations
            .iter()
            .find(|other| other.snapshot == "exact-first" && other.id == row.id)
            .unwrap();
        let differs =
            row.route != exact_first.route || row.local_checks != exact_first.local_checks;
        assert_eq!(
            differs,
            row.snapshot == "catch-all-first" && row.id != "unmatched",
            "original order effect for {} / {}",
            row.snapshot,
            row.id
        );
        assert_forwarding_case(&input, row, exact_first, input.policy(&row.snapshot)).await;
    }
}

#[tokio::test]
async fn q033_adguard_import_and_reload_match_the_original_routes() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-adguard-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-adguard-reference.json"
    ))
    .unwrap();
    let spec = input.adguard.as_ref().unwrap();
    let mut active = BTreeMap::new();
    for rows in reference
        .observations
        .chunk_by(|a, b| a.snapshot == b.snapshot)
    {
        let snapshot = &rows[0].snapshot;
        let stage = &spec.stages[snapshot];
        if !stage.reuse {
            active.clear();
        }
        assert_eq!(stage.files.len(), rows[0].file_loads.len());
        let mut files = Vec::new();
        for (revision, expected) in stage.files.iter().zip(&rows[0].file_loads) {
            assert_eq!(revision.file, expected.file);
            let file = active
                .entry(&revision.file)
                .or_insert_with(|| AdGuardUpstreams::new(revision.validation, 4096));
            let bytes = revision.encode(&spec.bodies[&revision.body]);
            let result = file.reload(bytes.as_slice());
            assert_eq!(
                result.is_ok(),
                expected.loaded,
                "{snapshot} / {}: {result:?}",
                revision.file
            );
            files.push(file.clone());
        }
        for row in rows {
            assert_forwarding_case(
                &input,
                row,
                row,
                input.policy_with_files(snapshot, files.clone()),
            )
            .await;
        }
    }
}

async fn assert_forwarding_case(
    input: &Inputs,
    row: &Observation,
    expected: &Observation,
    policy: ForwardingPolicy,
) {
    let case = input.queries.iter().find(|case| case.id == row.id).unwrap();
    let authority = Authority {
        locally_served: case.locally_served,
        local_checks: AtomicUsize::new(0),
    };
    let resolver = Resolver::default();
    let dispatcher = Dispatcher::new(&authority, &resolver, |_| true, 1232)
        .unwrap()
        .with_forwarding_policy(policy);
    let wire = dispatcher
        .dispatch(request(&case.name, case.client, case.rd))
        .await
        .unwrap();
    let reply = Message::from_vec(&wire).unwrap();
    let actual = resolver.0.into_inner().unwrap();
    if case.rd {
        assert_eq!(
            actual.as_slice(),
            std::slice::from_ref(&expected.route),
            "{} / {}",
            row.snapshot,
            row.id
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    } else {
        assert!(actual.is_empty());
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
    }
    assert_eq!(
        authority.local_checks.load(Ordering::Relaxed),
        expected.local_checks
    );
    assert!(!expected.public_ecs);
    assert!(reply.edns.is_none());
}

struct LocalAnswer(u8);

impl Lookup for LocalAnswer {
    async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
        (query.feed_name()?.as_str() == "local.lab.example.com").then(|| reply(query, self.0))
    }
}

struct UdpResolver;

impl Resolve for UdpResolver {
    async fn resolve(
        &self,
        query: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        let route = route?;
        let target = route.targets.first()?;
        assert_eq!(target.transport, ForwardTransport::Udp);
        let socket = UdpSocket::bind("127.0.0.1:0").await.ok()?;
        socket
            .connect(target.endpoint.parse::<SocketAddr>().ok()?)
            .await
            .ok()?;
        let mut bytes = [0; 512];
        let len = timeout_at(ingress.deadline, async {
            socket.send(&query.encode_public().ok()?).await.ok()?;
            socket.recv(&mut bytes).await.ok()
        })
        .await
        .ok()??;
        Datagram::decode(&bytes[..len]).ok()
    }
}

fn reply(request: &Datagram, last_octet: u8) -> Datagram {
    let mut answer = Message::from_vec(
        &request
            .reply(ResponseCode::NoError, true, 1232)
            .encode_public()
            .unwrap(),
    )
    .unwrap();
    answer.add_answer(Record::from_rdata(
        answer.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, last_octet))),
    ));
    Datagram::decode(&answer.to_vec().unwrap()).unwrap()
}

#[derive(Clone)]
struct QueryObservation {
    answer: Vec<u8>,
    peer: Option<SocketAddr>,
}

#[derive(Debug, Eq, PartialEq)]
enum Impact {
    Compared {
        route_changed: bool,
        answer_changed: bool,
    },
    Unknown,
}

fn compare_queries(
    before: &[Option<QueryObservation>],
    after: &[Option<QueryObservation>],
) -> Vec<Impact> {
    assert_eq!(before.len(), after.len());
    before
        .iter()
        .zip(after)
        .map(|(old, new)| match (old, new) {
            (Some(old), Some(new)) => Impact::Compared {
                route_changed: old.peer != new.peer,
                answer_changed: old.answer != new.answer,
            },
            _ => Impact::Unknown,
        })
        .collect()
}

#[tokio::test]
async fn q024_route_impact_observes_distinct_peers_when_answers_are_equal() {
    timeout(Duration::from_secs(5), async {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [first_address, second_address] = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let observed = tokio::sync::mpsc::unbounded_channel();
        let serve = |peer: UdpSocket, seen: tokio::sync::mpsc::UnboundedSender<(SocketAddr, String)>| async move {
            let mut buffer = [0; 512];
            while let Ok((length, client)) = peer.recv_from(&mut buffer).await {
                let query = Datagram::decode(&buffer[..length]).unwrap();
                seen.send((peer.local_addr().unwrap(), query.feed_name().unwrap())).unwrap();
                peer.send_to(&reply(&query, 19).encode_public().unwrap(), client).await.unwrap();
            }
        };
        let first_task = tokio::spawn(serve(first, observed.0.clone()));
        let second_task = tokio::spawn(serve(second, observed.0));
        let mut seen = observed.1;
        let group = |name: &str, endpoint: SocketAddr| ForwardGroup {
            name: name.into(),
            enabled: true,
            upstream_files: Vec::new(),
            rules: vec![ForwardRule::new(vec!["lab.example.com".into()], vec![ForwardTarget {
                transport: ForwardTransport::Udp, endpoint: endpoint.to_string(), validate_dnssec: false,
            }]).unwrap()],
        };
        let dispatcher = |endpoint: SocketAddr, local_address| {
            let policy = ForwardingPolicy::new(
                vec![("127.0.0.0/8".parse::<IpNet>().unwrap(), 0), ("127.0.0.2/32".parse().unwrap(), 1)],
                vec![group("changed", endpoint), group("stable", first_address)],
            ).unwrap();
            Dispatcher::new(LocalAnswer(local_address), UdpResolver, |ingress: Ingress| ingress.peer.ip().is_loopback(), 1232).unwrap()
                .with_forwarding_policy(policy)
        };
        let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let base = dispatcher(first_address, 55);
        let updated = dispatcher(second_address, 55);
        let local_update = dispatcher(first_address, 56);
        let name = "route.lab.example.com";
        let other_client = "127.0.0.2".parse().unwrap();
        let mut snapshots = Vec::new();
        for (snapshot, changed_peer, local_octet) in [
            (&base, first_address, 55),
            (&base, first_address, 55),
            (&updated, second_address, 55),
            (&local_update, first_address, 56),
        ] {
            let mut cases = Vec::new();
            for (client, expected) in [(client, changed_peer), (other_client, first_address)] {
                let answer = snapshot.dispatch(request(name, client, true)).await.unwrap();
                let (peer, queried_name) = seen.recv().await.unwrap();
                assert_eq!((peer, queried_name.as_str()), (expected, name));
                cases.push(Some(QueryObservation { answer, peer: Some(peer) }));
            }
            let answer = snapshot.dispatch(request("local.lab.example.com", client, true)).await.unwrap();
            assert!(matches!(Message::from_vec(&answer).unwrap().answers[0].data, RData::A(A(address))
                if address == Ipv4Addr::new(192, 0, 2, local_octet)));
            assert!(timeout(Duration::from_millis(50), seen.recv()).await.is_err());
            cases.push(Some(QueryObservation { answer, peer: None }));
            cases.push(None); // Missing client context, so there is no query observation.
            snapshots.push(cases);
        }
        let compared = |route_changed, answer_changed| Impact::Compared { route_changed, answer_changed };
        assert_eq!(compare_queries(&snapshots[0], &snapshots[1]), [
            compared(false, false), compared(false, false), compared(false, false), Impact::Unknown,
        ]);
        let route_only = [
            compared(true, false), compared(false, false), compared(false, false), Impact::Unknown,
        ];
        assert_eq!(compare_queries(&snapshots[0], &snapshots[2]), route_only);
        assert_eq!(compare_queries(&snapshots[0], &snapshots[3]), [
            compared(false, false), compared(false, false), compared(false, true), Impact::Unknown,
        ]);
        let mut suppressed = snapshots[2].clone();
        suppressed[0].as_mut().unwrap().peer = snapshots[0][0].as_ref().unwrap().peer;
        assert_ne!(compare_queries(&snapshots[0], &suppressed), route_only);
        let denied = updated.dispatch(request(name, "192.0.2.42".parse().unwrap(), true)).await.unwrap();
        assert_eq!(Message::from_vec(&denied).unwrap().metadata.response_code, ResponseCode::Refused);
        assert!(timeout(Duration::from_millis(50), seen.recv()).await.is_err());
        first_task.abort();
        second_task.abort();
    }).await.unwrap();
}
