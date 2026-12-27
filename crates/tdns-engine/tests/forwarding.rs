mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tdns_config::forwarding::{ForwardingConfig, ImportError};
use tdns_engine::blocking::{
    AdvancedFeed, AdvancedFeedKind, AdvancedGroup, AdvancedPolicy, ReportSource,
};
use tdns_engine::feeds::{FeedRules, ManagedFeed};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_policy::forwarding::{
    AdGuardUpstreams, ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
    SkippedDomains,
};
use tdns_policy::refresh::{FeedCache, Fetch, RefreshOutcome};
use tdns_policy::selector::GroupSelector;
use tdns_policy::{DomainZones, FeedFormat};
use tdns_transport::feed::FeedUrl;
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram, ResponseCode};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

use support::Scratch;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Inputs {
    network_group_map: BTreeMap<String, String>,
    forwarders: Box<RawValue>,
    narrow_rules: Box<RawValue>,
    snapshots: BTreeMap<String, Box<RawValue>>,
    queries: Vec<Case>,
    adguard: Option<AdGuardInput>,
    #[serde(default)]
    normalized_loop_exclusions: Vec<[String; 2]>,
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppConfig<'a> {
    network_group_map: &'a BTreeMap<String, String>,
    forwarders: &'a RawValue,
    groups: [AppGroup<'a>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppGroup<'a> {
    name: &'static str,
    forwardings: &'a RawValue,
    adguard_upstreams: Vec<AppFile<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppFile<'a> {
    config_file: &'a str,
    dnssec_validation: bool,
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Https3,
    DnsCrypt,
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
            ForwardTransport::DnsCrypt => Self::DnsCrypt,
        }
    }
}

impl Inputs {
    fn config(&self, snapshot: &str) -> Result<ForwardingConfig, ImportError> {
        let files = self.adguard.as_ref().map_or_else(Vec::new, |spec| {
            spec.stages[snapshot]
                .files
                .iter()
                .map(|file| AppFile {
                    config_file: &file.file,
                    dnssec_validation: file.validation,
                })
                .collect()
        });
        let config = AppConfig {
            network_group_map: &self.network_group_map,
            forwarders: &self.forwarders,
            groups: [
                AppGroup {
                    name: "primary",
                    forwardings: &self.snapshots[snapshot],
                    adguard_upstreams: files,
                },
                AppGroup {
                    name: "narrow",
                    forwardings: &self.narrow_rules,
                    adguard_upstreams: Vec::new(),
                },
            ],
        };
        let bytes = serde_json::to_vec(&config).unwrap();
        ForwardingConfig::read(bytes.as_slice())
    }

    fn policy(&self, snapshot: &str) -> ForwardingPolicy {
        self.policy_with_files(snapshot, &BTreeMap::new())
    }

    fn policy_with_files(
        &self,
        snapshot: &str,
        files: &BTreeMap<&str, (bool, AdGuardUpstreams)>,
    ) -> ForwardingPolicy {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ExpectedRule {
            #[serde(default)]
            ignored_domains: Vec<usize>,
        }

        let config = self
            .config(snapshot)
            .unwrap_or_else(|error| panic!("{snapshot}: {error}"));
        let (policy, skipped) = ForwardingPolicy::from_config(config, |file| {
            let path = file.path.to_str().unwrap();
            let (validation, handle) = files
                .get(path)
                .ok_or_else(|| io::Error::other("fixture file handle is missing"))?;
            assert_eq!(file.validate_dnssec, *validation, "{snapshot} / {path}");
            Ok(handle.clone())
        })
        .unwrap();
        let mut expected = Vec::new();
        for (group, rules) in [&self.snapshots[snapshot], &self.narrow_rules]
            .into_iter()
            .enumerate()
        {
            let rules: Vec<ExpectedRule> = serde_json::from_str(rules.get()).unwrap();
            for (rule, entry) in rules.into_iter().enumerate() {
                if !entry.ignored_domains.is_empty() {
                    expected.push(SkippedDomains {
                        group,
                        rule,
                        positions: entry.ignored_domains,
                    });
                }
            }
        }
        assert_eq!(skipped, expected, "{snapshot}");
        policy
    }
}

#[derive(Deserialize)]
struct Reference {
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
struct StartupReference {
    observations: Vec<StartupObservation>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StartupObservation {
    Rejected {
        snapshot: String,
        init_error: String,
    },
    Query(Observation),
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

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct ObservedRoute {
    network: String,
    group: String,
    rule: String,
    routes: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct Target {
    protocol: Protocol,
    forwarder: String,
    validation: bool,
}

#[derive(Serialize)]
struct DispatchObservation {
    local_checks: usize,
    resolver_routes: Vec<Option<ObservedRoute>>,
    rcode: u16,
    response_has_edns: bool,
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
    let name = name.strip_suffix('.').unwrap_or(name);
    // Fixture labels include slash, which Hickory's ASCII text parser rejects.
    let owner = if name.is_empty() {
        Name::root()
    } else {
        Name::from_labels(name.split('.').map(str::as_bytes)).unwrap()
    };
    let mut query = Message::new(100, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = rd;
    query.add_query(Query::query(owner, RecordType::A));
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
        assert_forwarding_case(&input, &row, input.policy(&row.snapshot)).await;
    }
}

#[tokio::test]
async fn q033_single_label_route_matches_original_declaration_order() {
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

    for row in reference.observations {
        assert_forwarding_case(&input, &row, input.policy(&row.snapshot)).await;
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
    replay_with_files(&input, reference).await;
}

#[tokio::test]
async fn q033_forwarding_rule_edges_match_the_original_routes() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-rule-edges-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-rule-edges-reference.json"
    ))
    .unwrap();
    replay_with_files(&input, reference).await;
}

#[tokio::test]
async fn q033_adguard_endpoint_schemes_match_the_reviewed_matrix() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-adguard-schemes-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-adguard-schemes-reference.json"
    ))
    .unwrap();
    replay_with_files(&input, reference).await;
}

#[tokio::test]
async fn q033_startup_distinguishes_missing_unknown_and_empty_forwarders() {
    replay_startup(
        include_str!("../../../evidence/s04/forwarding-config-startup-inputs.json"),
        include_str!("../../../evidence/s04/forwarding-config-startup-reference.json"),
    )
    .await;
}

#[tokio::test]
async fn q033_legacy_domain_shapes_match_the_original_routes() {
    replay_startup(
        include_str!("../../../evidence/s04/forwarding-config-domains-inputs.json"),
        include_str!("../../../evidence/s04/forwarding-config-domains-reference.json"),
    )
    .await;
}

#[tokio::test]
async fn q033_multi_pattern_entries_match_original_precedence() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-multi-pattern-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-multi-pattern-reference.json"
    ))
    .unwrap();
    let cases: BTreeSet<_> = reference
        .observations
        .iter()
        .map(|row| (row.snapshot.as_str(), row.id.as_str()))
        .collect();
    assert_eq!(cases.len(), reference.observations.len());
    for snapshot in input.snapshots.keys() {
        for query in &input.queries {
            assert!(cases.contains(&(snapshot.as_str(), query.id.as_str())));
        }
    }
    assert_eq!(cases.len(), input.snapshots.len() * input.queries.len());
    for row in reference.observations {
        assert_forwarding_case(&input, &row, input.policy(&row.snapshot)).await;
    }
}

#[tokio::test]
async fn s04_route_decisions_match_reference() {
    let input: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-route-decisions-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/forwarding-route-decisions-reference.json"
    ))
    .unwrap();
    assert_eq!(
        reference.observations.len(),
        input.snapshots.len() * input.queries.len()
    );
    let only = std::env::var("TDNS_FORWARDING_DECISION_CASE").ok();
    let mut executed = 0;
    for row in reference.observations {
        let case = format!("{}/{}", row.snapshot, row.id);
        if only.as_ref().is_some_and(|id| id != &case) {
            continue;
        }
        let observed = assert_forwarding_case(&input, &row, input.policy(&row.snapshot)).await;
        if only.is_some() {
            println!(
                "forwarding-decision {}",
                serde_json::json!({"case": case, "dispatch": observed})
            );
        }
        executed += 1;
    }
    assert_eq!(
        executed,
        if only.is_some() {
            1
        } else {
            input.snapshots.len() * input.queries.len()
        }
    );
}

async fn replay_startup(inputs: &str, reference: &str) {
    let input: Inputs = serde_json::from_str(inputs).unwrap();
    let reference: StartupReference = serde_json::from_str(reference).unwrap();
    let mut rejected = BTreeSet::new();
    let mut queries = BTreeSet::new();
    for row in &reference.observations {
        match row {
            StartupObservation::Rejected {
                snapshot,
                init_error,
            } => {
                let error = input
                    .config(snapshot)
                    .err()
                    .unwrap_or_else(|| panic!("{snapshot} initialized"));
                let category = match error {
                    ImportError::MissingRuleField { .. } => {
                        "System.Collections.Generic.KeyNotFoundException"
                    }
                    ImportError::InvalidRuleField { .. } => "System.InvalidOperationException",
                    ImportError::UnknownForwarder { .. } => "System.FormatException",
                    error => panic!("{snapshot}: {error}"),
                };
                assert_eq!(category, init_error, "{snapshot}");
                assert!(rejected.insert(snapshot));
            }
            StartupObservation::Query(row) => {
                assert!(queries.insert((&row.snapshot, row.id.as_str())));
                assert_forwarding_case(&input, row, input.policy(&row.snapshot)).await;
            }
        }
    }
    for snapshot in input
        .snapshots
        .keys()
        .filter(|snapshot| !rejected.contains(snapshot))
    {
        for query in &input.queries {
            assert!(
                queries.contains(&(snapshot, query.id.as_str())),
                "absent {snapshot} / {}",
                query.id
            );
        }
    }
    assert!(
        queries
            .iter()
            .all(|(snapshot, _)| !rejected.contains(snapshot))
    );
}

async fn replay_with_files(input: &Inputs, reference: Reference) {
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
        for (revision, expected) in stage.files.iter().zip(&rows[0].file_loads) {
            assert_eq!(revision.file, expected.file);
            let (validation, file) = active.entry(revision.file.as_str()).or_insert_with(|| {
                (
                    revision.validation,
                    AdGuardUpstreams::new(revision.validation, 4096),
                )
            });
            assert_eq!(
                *validation, revision.validation,
                "{snapshot} / {}",
                revision.file
            );
            let bytes = revision.encode(&spec.bodies[&revision.body]);
            let result = file.reload(bytes.as_slice());
            assert_eq!(
                result.is_ok(),
                expected.loaded,
                "{snapshot} / {}: {result:?}",
                revision.file
            );
        }
        for row in rows {
            assert_forwarding_case(input, row, input.policy_with_files(snapshot, &active)).await;
        }
    }
}

async fn assert_forwarding_case(
    input: &Inputs,
    row: &Observation,
    policy: ForwardingPolicy,
) -> DispatchObservation {
    let case = input.queries.iter().find(|case| case.id == row.id).unwrap();
    let (expected, expected_local_checks) = if input
        .normalized_loop_exclusions
        .iter()
        .any(|[snapshot, id]| snapshot == &row.snapshot && id == &row.id)
    {
        assert!(row.route.is_some());
        assert_eq!(row.local_checks, 1);
        (&None, 0)
    } else {
        (&row.route, row.local_checks)
    };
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
            std::slice::from_ref(expected),
            "{} / {}",
            row.snapshot,
            row.id
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    } else {
        assert!(actual.is_empty());
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
    }
    let local_checks = authority.local_checks.load(Ordering::Relaxed);
    assert_eq!(
        local_checks, expected_local_checks,
        "{} / {}",
        row.snapshot, row.id
    );
    assert!(!row.public_ecs);
    assert!(reply.edns.is_none());
    DispatchObservation {
        local_checks,
        resolver_routes: actual,
        rcode: reply.metadata.response_code.into(),
        response_has_edns: reply.edns.is_some(),
    }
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
    blocked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilterChange {
    Unchanged,
    NewlyAllowed,
    NewlyBlocked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Impact {
    Compared {
        route_changed: bool,
        answer_changed: bool,
        filter_change: FilterChange,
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
                filter_change: match (old.blocked, new.blocked) {
                    (true, false) => FilterChange::NewlyAllowed,
                    (false, true) => FilterChange::NewlyBlocked,
                    _ => FilterChange::Unchanged,
                },
            },
            _ => Impact::Unknown,
        })
        .collect()
}

#[derive(Debug, Default, Eq, PartialEq)]
struct ImpactSummary {
    changed: usize,
    unchanged: usize,
    unknown: usize,
    route_changes: usize,
    answer_changes: usize,
    newly_allowed: usize,
    newly_blocked: usize,
}

fn summarize(impacts: &[Impact]) -> ImpactSummary {
    let mut total = ImpactSummary::default();
    for &impact in impacts {
        let Impact::Compared {
            route_changed,
            answer_changed,
            filter_change,
        } = impact
        else {
            total.unknown += 1;
            continue;
        };
        total.route_changes += usize::from(route_changed);
        total.answer_changes += usize::from(answer_changed);
        total.newly_allowed += usize::from(filter_change == FilterChange::NewlyAllowed);
        total.newly_blocked += usize::from(filter_change == FilterChange::NewlyBlocked);
        if route_changed || answer_changed || filter_change != FilterChange::Unchanged {
            total.changed += 1;
        } else {
            total.unchanged += 1;
        }
    }
    total
}

const IMPACT_LIST_URL: &str = "https://feeds.example/impact.txt";
const IMPACT_LIST_NAME: &str = "filter.lab.example.com";

fn impact_feed(scratch: &Scratch, slot: &str, body: &[u8]) -> FeedRules {
    let source: FeedUrl = IMPACT_LIST_URL.parse().unwrap();
    let path = scratch.0.join(slot);
    let format = FeedFormat::AdvancedAdblock;
    let (mut cache, rejected) =
        FeedCache::open_for_source(path.clone(), format, 1024, source.digest()).unwrap();
    assert!(rejected.is_none());
    assert_eq!(
        cache
            .refresh(
                Fetch::Downloaded {
                    bytes: body,
                    last_modified: None
                },
                UNIX_EPOCH
            )
            .unwrap(),
        RefreshOutcome::Published
    );
    ManagedFeed::open(source, path, format, 1024)
        .unwrap()
        .subscribe()
}

#[tokio::test]
async fn q024_compares_policy_snapshots_with_independently_observed_peers() {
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
        let scratch = Scratch::new();
        let base_feed = impact_feed(&scratch, "before", b"||filter.lab.example.com^\n");
        let edited_feed = impact_feed(&scratch, "after", b"||filter.lab.example.com^\n@@||filter.lab.example.com^\n");
        let networks = vec![("127.0.0.0/8".parse::<IpNet>().unwrap(), 0), ("127.0.0.2/32".parse().unwrap(), 1)];
        let dispatcher = |endpoint: SocketAddr, local_address, affected_feed: FeedRules| {
            let forwarding = ForwardingPolicy::new(
                networks.clone(),
                vec![group("changed", endpoint), group("stable", first_address)],
            ).unwrap();
            let blocking_groups = [("changed", affected_feed), ("stable", base_feed.clone())]
                .into_iter()
                .map(|(name, rules)| AdvancedGroup {
                    name: name.into(),
                    enabled: true,
                    reporting: true,
                    domains: DomainZones::configured(Vec::new(), Vec::new()).unwrap(),
                    mode: BlockingMode::NxDomain,
                    feeds: vec![AdvancedFeed {
                        rules,
                        source: ReportSource::PublicUrl { feed_id: "impact".into(), url: IMPACT_LIST_URL.into() },
                        kind: AdvancedFeedKind::Adblock,
                        mode: None,
                    }],
                })
                .collect();
            let advanced = AdvancedPolicy::new(
                GroupSelector::new(Vec::new(), networks.clone()),
                blocking_groups,
                BlockingSoa::new("fixture.example", 30).unwrap(),
            );
            Dispatcher::new(LocalAnswer(local_address), UdpResolver, |ingress: Ingress| ingress.peer.ip().is_loopback(), 1232).unwrap()
                .with_forwarding_policy(forwarding)
                .with_advanced_policy(advanced)
        };
        let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let base = dispatcher(first_address, 55, base_feed.clone());
        let updated = dispatcher(second_address, 55, base_feed.clone());
        let local_update = dispatcher(first_address, 56, base_feed.clone());
        let list_update = dispatcher(first_address, 55, edited_feed);
        let name = "route.lab.example.com";
        let other_client = "127.0.0.2".parse().unwrap();
        let mut snapshots = Vec::new();
        for (snapshot, changed_peer, local_octet, list_allows_client) in [
            (&base, first_address, 55, false),
            (&base, first_address, 55, false),
            (&updated, second_address, 55, false),
            (&local_update, first_address, 56, false),
            (&list_update, first_address, 55, true),
        ] {
            let mut cases = Vec::new();
            for (client, expected) in [(client, changed_peer), (other_client, first_address)] {
                let answer = snapshot.dispatch(request(name, client, true)).await.unwrap();
                let (peer, queried_name) = seen.recv().await.unwrap();
                assert_eq!((peer, queried_name.as_str()), (expected, name));
                cases.push(Some(QueryObservation { answer, peer: Some(peer), blocked: false }));
            }
            let answer = snapshot.dispatch(request("local.lab.example.com", client, true)).await.unwrap();
            assert!(matches!(Message::from_vec(&answer).unwrap().answers[0].data, RData::A(A(address))
                if address == Ipv4Addr::new(192, 0, 2, local_octet)));
            assert!(timeout(Duration::from_millis(50), seen.recv()).await.is_err());
            cases.push(Some(QueryObservation { answer, peer: None, blocked: false }));
            for (client, group, allows) in [(client, "changed", list_allows_client), (other_client, "stable", false)] {
                let mut packet = request(IMPACT_LIST_NAME, client, true);
                let mut query = Message::from_vec(&packet.payload).unwrap();
                query.edns = Some(Edns::new());
                packet.payload = query.to_vec().unwrap();
                let answer = snapshot.dispatch(packet).await.unwrap();
                let decoded = Message::from_vec(&answer).unwrap();
                let blocked = decoded.metadata.response_code == ResponseCode::NXDomain;
                assert_eq!(blocked, !allows);
                let edns = decoded.edns.as_ref().unwrap();
                let peer = if allows {
                    assert!(edns.options().get(EdnsCode::Unknown(15)).is_none());
                    let (peer, name) = seen.recv().await.unwrap();
                    assert_eq!((peer, name.as_str()), (first_address, IMPACT_LIST_NAME));
                    assert!(matches!(decoded.answers[0].data, RData::A(A(address))
                        if address == Ipv4Addr::new(192, 0, 2, 19)));
                    Some(peer)
                } else {
                    let report = format!("source=advanced-blocking-app; group={group}; blockListUrl={IMPACT_LIST_URL}; domain={IMPACT_LIST_NAME}");
                    let mut ede = vec![0, 15];
                    ede.extend_from_slice(report.as_bytes());
                    assert_eq!(edns.options().get(EdnsCode::Unknown(15)), Some(&EdnsOption::Unknown(15, ede)));
                    assert!(timeout(Duration::from_millis(50), seen.recv()).await.is_err());
                    None
                };
                cases.push(Some(QueryObservation { answer, peer, blocked }));
            }
            cases.extend([None, None]); // Missing client or listener context.
            snapshots.push(cases);
        }
        let compared = |route_changed, answer_changed, filter_change| Impact::Compared {
            route_changed, answer_changed, filter_change,
        };
        let unchanged = compared(false, false, FilterChange::Unchanged);
        let baseline = [unchanged, unchanged, unchanged, unchanged, unchanged, Impact::Unknown, Impact::Unknown];
        let [before, replay, route_edit, local_edit, exception_edit] = snapshots.as_slice() else {
            panic!("expected five observed snapshots");
        };
        let repeated = compare_queries(before, replay);
        assert_eq!(repeated, baseline);
        assert_eq!(summarize(&repeated), ImpactSummary {
            unchanged: 5, unknown: 2, ..ImpactSummary::default()
        });
        let mut route_only = baseline;
        route_only[0] = compared(true, false, FilterChange::Unchanged);
        assert_eq!(compare_queries(before, route_edit), route_only);
        let mut local_only = baseline;
        local_only[2] = compared(false, true, FilterChange::Unchanged);
        assert_eq!(compare_queries(before, local_edit), local_only);
        let mut exception_only = baseline;
        exception_only[3] = compared(true, true, FilterChange::NewlyAllowed);
        let exception = compare_queries(before, exception_edit);
        assert_eq!(exception, exception_only);
        assert_eq!(summarize(&exception), ImpactSummary {
            changed: 1, unchanged: 4, unknown: 2, route_changes: 1,
            answer_changes: 1, newly_allowed: 1, newly_blocked: 0,
        });
        exception_only[3] = compared(true, true, FilterChange::NewlyBlocked);
        assert_eq!(compare_queries(exception_edit, before), exception_only);
        let mut suppressed = route_edit.clone();
        suppressed[0].as_mut().unwrap().peer = before[0].as_ref().unwrap().peer;
        assert_ne!(compare_queries(before, &suppressed), route_only);
        let denied = updated.dispatch(request(name, "192.0.2.42".parse().unwrap(), true)).await.unwrap();
        assert_eq!(Message::from_vec(&denied).unwrap().metadata.response_code, ResponseCode::Refused);
        assert!(timeout(Duration::from_millis(50), seen.recv()).await.is_err());
        first_task.abort();
        second_task.abort();
    }).await.unwrap();
}
