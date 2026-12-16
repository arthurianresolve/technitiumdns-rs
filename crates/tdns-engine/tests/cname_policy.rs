mod support;

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use hickory_proto::op::Message;
use hickory_proto::rr::{
    Name, RData, Record,
    rdata::{A, AAAA, CNAME, TXT},
};
use serde::Deserialize;
use tdns_engine::blocking::{AdvancedGroup, AdvancedPolicy, CoreFeedPolicy, ReportSource};
use tdns_engine::feeds::ManagedFeed;
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_policy::refresh::{FeedCache, Fetch, RefreshOutcome};
use tdns_policy::selector::{GroupSelector, ListenerContext, ListenerRule};
use tdns_policy::{Action, DomainZones, FeedFormat};
use tdns_transport::feed::FeedUrl;
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram, ResponseCode};
use tokio::time::Instant;

use support::Scratch;

#[derive(Deserialize)]
struct Inputs {
    server_domain: String,
    feed_url: String,
    chain: [String; 3],
    address: Ipv4Addr,
    address_ipv6: Option<Ipv6Addr>,
    terminal_text: Option<String>,
    ttl: u32,
    block_ttl: u32,
    udp_limit: u16,
    cases: Vec<Case>,
    advanced: Option<AppConfig>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    id: u16,
    blocked: Option<String>,
    allowed: Option<String>,
    client: Option<IpAddr>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    listeners: BTreeMap<SocketAddr, String>,
    #[serde(default)]
    rules: BTreeMap<String, Rules>,
}

#[derive(Clone, Default, Deserialize)]
struct Rules {
    allow: Vec<String>,
    block: Vec<String>,
}

#[derive(Deserialize)]
struct AppConfig {
    groups: Vec<GroupConfig>,
    networks: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct GroupConfig {
    name: String,
    reporting: bool,
    addresses: Option<Vec<IpAddr>>,
}

#[derive(Deserialize)]
struct Reference {
    packets: Vec<Packet>,
}

#[derive(Deserialize)]
struct Packet {
    id: u16,
    test: String,
    query_hex: String,
    response_hex: String,
    peer_queries: Vec<String>,
    client: Option<IpAddr>,
    listener: Option<SocketAddr>,
    selected_group: Option<String>,
}

fn from_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct Authority;
impl Lookup for Authority {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

struct CompleteChain<'a> {
    answers: &'a [Record],
    entries: &'a AtomicUsize,
    udp_limit: u16,
}

impl Resolve for CompleteChain<'_> {
    async fn resolve(
        &self,
        query: &Datagram,
        _: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        assert!(route.is_none());
        self.entries.fetch_add(1, Ordering::Relaxed);
        let wire = query
            .reply(ResponseCode::NoError, true, self.udp_limit)
            .encode_public()
            .unwrap();
        let mut answer = Message::from_vec(&wire).unwrap();
        answer.answers.extend_from_slice(self.answers);
        Some(Datagram::decode(&answer.to_vec().unwrap()).unwrap())
    }
}

#[tokio::test]
async fn core_cname_policy_matches_original_chain_and_client_reply() {
    replay(
        include_str!("../../../evidence/s04/cname-inputs.json"),
        include_str!("../../../evidence/s04/cname-reference.json"),
    )
    .await;
}

#[tokio::test]
async fn advanced_cname_policy_matches_original_client_and_listener_precedence() {
    replay(
        include_str!("../../../evidence/s04/cname-advanced-inputs.json"),
        include_str!("../../../evidence/s04/cname-advanced-reference.json"),
    )
    .await;
}

async fn replay(inputs: &str, reference: &str) {
    let inputs: Inputs = serde_json::from_str(inputs).unwrap();
    let reference: Reference = serde_json::from_str(reference).unwrap();
    assert_eq!(inputs.cases.len(), reference.packets.len());
    let [alias, middle, end] = inputs
        .chain
        .each_ref()
        .map(|name| Name::from_ascii(name).unwrap());
    let aliases = [
        Record::from_rdata(alias, inputs.ttl, RData::CNAME(CNAME(middle.clone()))),
        Record::from_rdata(middle, inputs.ttl, RData::CNAME(CNAME(end.clone()))),
    ];
    let scratch = Scratch::new();
    for (case, expected) in inputs.cases.iter().zip(reference.packets) {
        assert_eq!((case.id, &case.name), (expected.id, &expected.test));
        let client = case.client.unwrap_or(Ipv4Addr::LOCALHOST.into());
        let loopback = if client.is_ipv6() {
            Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        let ingress = Ingress {
            proxy_peer: None,
            listener: SocketAddr::new(loopback, 54055),
            peer: SocketAddr::new(client, 53001),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let entries = AtomicUsize::new(0);
        let terminal = match case.kind.as_deref() {
            None | Some("A") => RData::A(A(inputs.address)),
            Some("AAAA") => RData::AAAA(AAAA(inputs.address_ipv6.unwrap())),
            Some("TXT") => {
                let text = inputs.terminal_text.as_ref().unwrap();
                RData::TXT(TXT::try_new(std::iter::once(text.as_bytes())).unwrap())
            }
            Some(kind) => panic!("unsupported fixture question type: {kind}"),
        };
        let chain = [
            aliases[0].clone(),
            aliases[1].clone(),
            Record::from_rdata(end.clone(), inputs.ttl, terminal),
        ];
        let mut dispatcher = Dispatcher::new(
            Authority,
            CompleteChain {
                answers: &chain,
                entries: &entries,
                udp_limit: inputs.udp_limit,
            },
            |_| true,
            inputs.udp_limit,
        )
        .unwrap();
        let authority = BlockingSoa::new(&inputs.server_domain, inputs.block_ttl).unwrap();
        if inputs.advanced.is_none() || case.blocked.is_some() || case.allowed.is_some() {
            let path = scratch.0.join(case.id.to_string());
            dispatcher = dispatcher.with_core_feed_policy(core_policy(
                case,
                &inputs.feed_url,
                path,
                authority.clone(),
            ));
        }
        if let Some(app) = &inputs.advanced {
            assert_eq!(expected.client, Some(client));
            assert_eq!(expected.listener, Some(ingress.listener));
            let (selector, groups) = app.compile(case);
            let listener = ListenerContext {
                socket: Some(ingress.listener),
                ..ListenerContext::default()
            };
            let selected = selector
                .select(listener, client)
                .map(|&index| groups[index].name.as_str());
            assert_eq!(
                selected,
                expected.selected_group.as_deref(),
                "app group for {}",
                case.name
            );
            dispatcher =
                dispatcher.with_advanced_policy(AdvancedPolicy::new(selector, groups, authority));
        }
        let answer = dispatcher
            .dispatch(ClientRequest::new(ingress, from_hex(&expected.query_hex)))
            .await
            .unwrap();
        assert_eq!(
            entries.load(Ordering::Relaxed),
            usize::from(!expected.peer_queries.is_empty()),
            "resolver entry for {}",
            case.name
        );
        assert_eq!(
            Message::from_vec(&answer).unwrap(),
            Message::from_vec(&from_hex(&expected.response_hex)).unwrap(),
            "client response for {}",
            case.name
        );
    }
}

fn core_policy(case: &Case, url: &str, path: PathBuf, authority: BlockingSoa) -> CoreFeedPolicy {
    const FORMAT: FeedFormat = FeedFormat::Core(Action::Block);
    let source: FeedUrl = url.parse().unwrap();
    let mut synthetic = String::new();
    if let Some(blocked) = &case.blocked {
        synthetic.push_str(&format!("{blocked}\n"));
    }
    if let Some(allowed) = &case.allowed {
        synthetic.push_str(&format!("@@||{allowed}^\n"));
    }
    if !synthetic.is_empty() {
        let (mut cache, rejected) =
            FeedCache::open_for_source(path.clone(), FORMAT, 1024, source.digest()).unwrap();
        assert!(rejected.is_none());
        assert_eq!(
            cache
                .refresh(
                    Fetch::Downloaded {
                        bytes: synthetic.as_bytes(),
                        last_modified: None
                    },
                    UNIX_EPOCH
                )
                .unwrap(),
            RefreshOutcome::Published
        );
    }
    let feed = ManagedFeed::open(source, path, FORMAT, 1024).unwrap();
    assert!(feed.rejected_cache().is_none());
    CoreFeedPolicy::new(
        vec![(feed.subscribe(), ReportSource::PublicUrl(url.into()))],
        authority,
    )
    .with_reporting(true)
}

impl AppConfig {
    fn compile(&self, case: &Case) -> (GroupSelector<usize>, Vec<AdvancedGroup>) {
        let index = |name: &str| {
            self.groups
                .iter()
                .position(|group| group.name == name)
                .unwrap()
        };
        let networks = self
            .networks
            .iter()
            .map(|(network, name)| (network.parse().unwrap(), index(name)))
            .collect();
        let listeners = case
            .listeners
            .iter()
            .map(|(socket, name)| (ListenerRule::Socket(*socket), index(name)))
            .collect();
        let groups = self
            .groups
            .iter()
            .map(|group| {
                let rules = case.rules.get(&group.name).cloned().unwrap_or_default();
                let mode = match &group.addresses {
                    None => BlockingMode::NxDomain,
                    Some(addresses) => {
                        let mut ipv4 = Vec::new();
                        let mut ipv6 = Vec::new();
                        for &address in addresses {
                            match address {
                                IpAddr::V4(address) => ipv4.push(address),
                                IpAddr::V6(address) => ipv6.push(address),
                            }
                        }
                        BlockingMode::Addresses { ipv4, ipv6 }
                    }
                };
                AdvancedGroup {
                    name: group.name.clone(),
                    enabled: true,
                    reporting: group.reporting,
                    domains: DomainZones::configured(rules.allow, rules.block).unwrap(),
                    mode,
                    feeds: Vec::new(),
                }
            })
            .collect();
        (GroupSelector::new(listeners, networks), groups)
    }
}
