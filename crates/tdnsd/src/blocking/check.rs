//! Local filtering diagnostics for an immutable, saved policy snapshot.

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use serde_json::{Value, json};
use tdns_config::blocking::valid_listener_host;
use tdns_engine::blocking::{
    AdvancedFeedKind, Explanation, MAX_POLICY_TARGETS, RuleSource, Verdict,
};
use tdns_policy::selector::Selection;
use tdns_transport::{Ingress, ListenerName, Transport};
use tdns_wire::datagram::{Datagram, RecordType};
use tokio::time::Instant;

use super::{LoadMode, Snapshot};
use crate::dns::{CLIENT_UDP_PAYLOAD, check_policy};

const USAGE: &str = "Usage: tdnsd policy check --blocking-config PATH --client IP --listener IP:PORT --name NAME --type TYPE
    [--transport udp|tcp|dot|doq|doh2|doh3] [--listener-name SNI_OR_HTTPS_AUTHORITY]
    [--edns] [--cname TARGET]... [--show-rule]
Check the saved blocking policy at an assumed authority miss. No DNS lookup or feed refresh.
Supply up to 16 ordered CNAME targets. --show-rule includes private group, rule and feed IDs.";

struct Check {
    config: PathBuf,
    ingress: Ingress,
    listener_name: Option<ListenerName>,
    query: Datagram,
    kind: RecordType,
    targets: Vec<String>,
    show: bool,
}

impl Check {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Self>, &'static str> {
        if args.next().as_deref() != Some("check") {
            return Err(USAGE);
        }
        let mut config = None;
        let mut client = None;
        let mut listener = None;
        let mut host = None;
        let mut transport = None;
        let mut name = None;
        let mut kind = None;
        let mut targets = Vec::new();
        let mut show = false;
        let mut edns = false;
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or(USAGE)
            };
            match flag.as_str() {
                "-h" | "--help" => return Ok(None),
                "--blocking-config" if config.is_none() => config = Some(PathBuf::from(value()?)),
                "--client" if client.is_none() => {
                    client = Some(
                        value()?
                            .parse::<IpAddr>()
                            .map_err(|_| "invalid client IP")?,
                    )
                }
                "--listener" if listener.is_none() => {
                    let socket = value()?
                        .parse::<SocketAddr>()
                        .map_err(|_| "invalid listener socket")?;
                    if socket.port() == 0 || socket.ip().is_unspecified() {
                        return Err("supply the listener destination IP and port");
                    }
                    listener = Some(socket);
                }
                "--listener-name" if host.is_none() => host = Some(value()?),
                "--name" if name.is_none() => name = Some(value()?),
                "--type" if kind.is_none() => {
                    kind = Some(
                        value()?
                            .to_ascii_uppercase()
                            .parse::<RecordType>()
                            .map_err(|_| "invalid query type")?,
                    );
                }
                "--transport" if transport.is_none() => {
                    transport = Some(match value()?.as_str() {
                        "udp" => Transport::Udp,
                        "tcp" => Transport::Tcp,
                        "dot" => Transport::Dot,
                        "doq" => Transport::Doq,
                        "doh2" => Transport::Doh2,
                        "doh3" => Transport::Doh3,
                        _ => return Err(USAGE),
                    });
                }
                "--cname" if targets.len() < MAX_POLICY_TARGETS => targets.push(value()?),
                "--edns" if !edns => edns = true,
                "--show-rule" if !show => show = true,
                _ => return Err(USAGE),
            }
        }
        let transport = transport.unwrap_or(Transport::Udp);
        let listener_name = host
            .map(|host| listener_name(transport, &host))
            .transpose()?;
        let kind = kind.ok_or(USAGE)?;
        let query = Datagram::policy_question(
            &name.ok_or(USAGE)?,
            kind,
            edns.then_some(CLIENT_UDP_PAYLOAD),
        )
        .map_err(|_| "invalid ASCII DNS name")?;
        Ok(Some(Self {
            config: config.ok_or(USAGE)?,
            ingress: Ingress {
                peer: SocketAddr::new(client.ok_or(USAGE)?, 0),
                listener: listener.ok_or(USAGE)?,
                transport,
                proxy_peer: None,
                deadline: Instant::now(),
            },
            listener_name,
            query,
            kind,
            targets,
            show,
        }))
    }

    async fn evaluate(&self) -> Result<Value, &'static str> {
        let snapshot = Snapshot::load(&self.config, LoadMode::Inspect)
            .map_err(|_| "cannot read or validate blocking configuration or saved feeds")?;
        let now = SystemTime::now();
        let mut due = 0;
        for (_, feed) in &snapshot.feeds {
            if feed.rejected_cache().is_some() {
                return Err("incomplete policy: rejected saved feed");
            }
            let accepted = feed
                .accepted_at()
                .await
                .ok_or("incomplete policy: missing saved feed")?;
            if now.duration_since(accepted).unwrap_or_default() >= snapshot.interval {
                due += 1;
            }
        }
        let result = check_policy(
            snapshot.policy,
            &self.query,
            self.ingress,
            self.listener_name.as_ref(),
            &self.targets,
        )
        .map_err(|_| "unsupported question or invalid CNAME target")?;
        Ok(self.report(result, snapshot.feeds.len(), due))
    }

    fn report(&self, result: Explanation, feeds: usize, due: usize) -> Value {
        let group = result.group.as_ref();
        let matched = result.matched.as_ref();
        let mut report = json!({
            "version": 1,
            "scope": "saved_blocking_policy",
            "type": self.kind.to_string(),
            "transport": format!("{:?}", self.ingress.transport).to_ascii_lowercase(),
            "edns": self.query.has_edns(),
            "saved_feeds": feeds,
            "feeds_due_for_refresh": due,
            "verdict": match result.verdict {
                Verdict::ClientDenied => "client_denied",
                Verdict::Truncate => "truncate",
                Verdict::Pass => "pass",
                Verdict::Allow => "allow",
                Verdict::Block => "block",
            },
            "targets_checked": result.targets_checked,
            "selector": group.map(|g| match g.selection {
                Selection::ClientNetwork => "client_network",
                Selection::Socket => "socket",
                Selection::TlsName => "tls_name",
                Selection::HttpsAuthority => "https_authority",
            }),
            "group_enabled": group.map(|g| g.enabled),
            "rule_source": matched.map(|rule| match rule.source {
                RuleSource::Core => "core",
                RuleSource::ExplicitDomain => "explicit_domain",
                RuleSource::ExplicitRegex => "explicit_regex",
                RuleSource::Feed(AdvancedFeedKind::Hosts) => "hosts",
                RuleSource::Feed(AdvancedFeedKind::Regex) => "regex_feed",
                RuleSource::Feed(AdvancedFeedKind::Adblock) => "adblock",
            }),
            "matching_feeds": matched.map_or(0, |rule| rule.feed_ids.len()),
            "block": result.block_code.map(|code| json!({
                "rcode": u16::from(code),
                "answers": result.block_answers,
                "ede": result.block_ede,
            })),
            "redacted": !self.show,
        });
        if self.show {
            report["group"] = json!(group.map(|g| &g.name));
            report["rule"] = json!(matched.map(|rule| &rule.text));
            report["feed_ids"] = json!(matched.map(|rule| &rule.feed_ids));
        }
        report
    }
}

fn listener_name(transport: Transport, text: &str) -> Result<ListenerName, &'static str> {
    const INVALID: &str = "invalid listener name for transport";
    match transport {
        Transport::Dot | Transport::Doq
            if valid_listener_host(text) && text.parse::<IpAddr>().is_err() =>
        {
            Ok(ListenerName::Tls(text.into()))
        }
        Transport::Doh2 | Transport::Doh3 => {
            let authority = text.parse::<http::uri::Authority>().map_err(|_| INVALID)?;
            let name = ListenerName::from_authority(&authority).ok_or(INVALID)?;
            if matches!(name, ListenerName::Https { port: 0, .. })
                || !valid_listener_host(authority.host())
            {
                return Err(INVALID);
            }
            Ok(name)
        }
        _ => Err(INVALID),
    }
}

pub(crate) async fn run(args: impl Iterator<Item = String>) -> ExitCode {
    let check = match Check::parse(args) {
        Ok(Some(check)) => check,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("tdnsd: {error}");
            return ExitCode::from(2);
        }
    };
    match check.evaluate().await {
        Ok(report) => {
            if writeln!(io::stdout().lock(), "{report}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("tdnsd: {error}");
            ExitCode::FAILURE
        }
    }
}
