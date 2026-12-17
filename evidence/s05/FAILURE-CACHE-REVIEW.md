# S05-FAILURE-001: native resolver failure cache candidate

Status: paired original and daemon observations for cold SERVFAIL; S05 remains
open. The response EDE difference was corrected on the candidate after a
failing test. Cold timeout remains a separate uncaptured case.

The source is [`native/pool.rs`](../../crates/tdns-resolver/src/pool.rs) and its
loopback and state tests in [`native/pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs).
The route key includes the resolver generation, question, route and checking
mode. A cold `Upstream`, typed peer SERVFAIL or `Bogus` result is retained for the configured
`failure_secs` (1–300 seconds, default 10). A matching repeat returns the same
SERVFAIL category without starting upstream work. Local `Busy` and `Deadline`
outcomes are not retained. Existing fresh or eligible stale answers keep their
prior refresh and backoff behavior. Failure entries are bounded to the smaller
of 1,024 and the configured answer-entry limit, without evicting live answers.
Expiry permits a new worker; successful resolution removes any retained
failure for that key. DNSSEC checking and CD use distinct keys, so a checked
validation failure cannot suppress an unchecked query.

This behavior follows [RFC 9520 §3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2),
which requires bounded failure caching for 1–300 seconds and recommends an
operator-configurable minimum. The default is 10 seconds, matching the pinned
[`CacheZoneManager.FAILURE_RECORD_TTL`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L41).
The existing
[paired bad-cache expiry capture](resolver-validation-failure-expiry-reference.json)
observes a DNSSEC validation failure reused without upstream work, then
queried again after 11.25 seconds. That is related evidence. The matched cold
SERVFAIL capture below tests a different upstream failure class. The original's
response, retry timing and state for a matched cold timeout remain missing.
The broader failed-zone and
ancestor-query rules in RFC 9520 §3.3 are not established by this per-question
cache.

## Pinned cold SERVFAIL observation

The development-only `bash tools/reference/capture_resolver_reply.sh --failure`
runner starts the pinned original in an isolated network namespace with a
controlled loopback UDP peer. Its [input](resolver-failure-inputs.json) requests
the name `failed.lab.example.com` with EDNS 1232, first ID 54100, a one-second
client and forwarder budget, no stale service, a controlled upstream SERVFAIL,
and a later A response after 11.25 seconds. Two independent processes in
`.reference/resolver-failure-runs/run.V0v8BT` (PIDs 2359744 and 2359802)
and two more in `run.2iLQws` (PIDs 2359944 and 2360020) produced the same
[normalized report](resolver-failure-reference.json), SHA-256
`bf654e2a035db05f9a220373dfc8b284822264def1aabb196e6c64901adc8e8f`.
The input SHA-256 is
`102d06e1f84b39a418cd67dd54c46b3281177fe5c76b546d278909bf0d27424e`.
The report records original server and library assembly identities and loaded
SHA-256 digests, en-US culture, exact client replies, published failure state,
and controlled peer packets. Six comparator controls rejected altered wire
RCODE, removed recovery packet, changed cached EDE, changed peer port,
changed loaded assembly digest, and process reuse. A subsequent `--stale`
rerun retained the frozen stale report digest
`2e1afe25d93c28bd298d633574c58c41cd991dfc662ad9d2cb45d89cf6123362`.

The original returned SERVFAIL and EDE 22 (upstream SERVFAIL detail) plus EDE
13 (cached error detail) on the first and warm requests. The warm request made
zero additional peer requests in the 100 ms observation window. After 11.25
seconds it sent a second peer request and returned the controlled A record
`192.0.2.9` with TTL 60 and no EDE.

The Rust daemon test
`s05_failure_001_cold_servfail_matches_reference_peer_and_expiry` uses the
same name, IDs, peer response sequence, default ten-second failure lifetime,
11.25-second delay and 100 ms quiet window. The first run with an exact EDE
assertion failed: the Rust reply had `[]` where the frozen reference required
EDE 22 with the controlled peer address and EDE 13 with the question. Hickory
reports the upstream RCODE as `DnsError::ResponseCode(ServFail)`; the Rust
adapter had collapsed it into generic `Failure::Upstream`. The corrected
adapter retains a typed peer SERVFAIL through the failure cache and renders
both observed EDE options only for that category. The focused daemon test then
passed: SERVFAIL, EDE 22 and 13 on cold and warm replies, zero warm peer
packets, and positive post-expiry recovery. The separate no-response timeout
test still requires no peer-specific EDE. These checks cover the frozen input
fields; they do not prove all forwarding error categories or full S05 parity.

## First discrepancy and corrected observation

At `1181762236dcba50ec25dc28189655bd28d64e48`, after adding only the
`cold_failure_suppresses_repeat_peer_work_without_poisoning_another_name`
test, this command failed because the second same-name request sent another
packet to the controlled UDP peer:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver cold_failure_suppresses_repeat_peer_work -- --nocapture
```

The observed assertion was `timeout(Duration::from_millis(50), held(&socket)).await.is_err()`.
After the candidate change, the same command passed: one test passed, zero
failed. The full native pool group initially failed the existing worker-expiry
test because it expected an immediate retry. That test now checks the cached
failure, expires its deadline explicitly, then confirms fresh peer work and
successful recovery. Nine native pool tests passed after that correction.

The pool loopback test observes a controlled peer and a measured zero repeat
packet within 50 ms. It is not a pinned-reference comparison.

## Integrated daemon observation

[`resolver_failure.rs`](../../crates/tdnsd/tests/resolver_failure.rs) starts a
fresh daemon with `--resolver-config`, a synthetic UDP peer and an EDNS client.
With `worker_ms=250`, `client_ms=1000` and `failure_secs=1`, the first request
sent one peer question, received no peer response and returned SERVFAIL with
RD/RA and no EDE. A new-ID repeat returned the same category with **zero**
additional peer packets in a bounded 100 ms window. A different name then
reached the peer and returned a controlled A answer, providing a positive
observer control. After 1,050 ms the failed name reached the peer again and
returned A; a warm repeat returned A with zero new peer packets. Every client
reply was checked for ID, question and source. The exact final test passed in
two separate `cargo test` invocations, each with a fresh daemon process.

The no-response test establishes candidate daemon behavior, not pinned-original
timeout behavior. Before S05 reacceptance, review this correction and capture
the original cold timeout twice on matched inputs,
test checked DNSSEC failure and stale recovery through the daemon, and review
any intentional difference. Production performance acceptance remains separate.

## Candidate checks

The following checks passed on the candidate based on `1181762`, using the
installed Rust 1.99.1 toolchain and the committed lockfile:

```sh
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --locked --offline -p tdns-resolver --features dnscrypt native::pool::tests
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
git diff --check
```

The default workspace test run finished with exit code 0; the DNSCrypt-enabled
pool group passed all nine tests. The one-line expiry-time correction followed
the workspace run and was covered by the subsequent feature-enabled pool run
and workspace Clippy. The API checker reported 287 pairs and one fallback;
its upstream and client source comparisons were skipped. The offline evidence
verifier passed 204 tests and explicitly does not prove a new independent
reference capture. Existing ignored specialist tests remain outside this run.

The later integrated daemon check passed twice with the default build and
once with DNSCrypt enabled:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
cargo +1.99.1 test --locked --offline -p tdnsd --features dnscrypt --test resolver_failure
```

The DNSCrypt-enabled invocation also passed once. Workspace all-targets
Clippy with `-D warnings`, formatting and `git diff --check` passed after the
daemon test was added.

## Peer SERVFAIL diagnostic correction

On the candidate based on `fb6873c`, the focused test first failed with an
empty Rust EDE list versus the original's ordered EDE 22 and 13. After retaining
`DnsError::ResponseCode(ServFail)` as a peer-specific failure and preserving it
through the bounded failure cache, these commands passed:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --locked --offline -p tdnsd --features dnscrypt --test resolver_failure
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py
git diff --check
```

The focused default and DNSCrypt-enabled tests each passed two tests. The
workspace test command exited zero; its ignored specialist cases remain
outside this run. The offline evidence verifier passed 204 tests. The API
checker reported 287 pairs and one fallback, with upstream and client source
comparison unavailable without the optional inputs. This is a candidate
correction, not a renewed S05 acceptance review.

## Default lifetime correction

The first candidate set `failure_secs` to one second by default. Reviewing the
pinned `CacheZoneManager` and its paired bad-cache expiry observation showed a
10-second default. The candidate default was corrected to 10 seconds, while
the daemon recovery test requests one second explicitly to exercise operator
configuration. On the corrected candidate, all nine native pool tests and the
daemon test passed; workspace all-targets Clippy with `-D warnings`, formatting
and `git diff --check` passed. This correction does not turn the related
DNSSEC observation into a matched cold-timeout comparison.
