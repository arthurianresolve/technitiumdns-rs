# S05-FAILURE-001: native resolver failure cache candidate

Status: candidate-only Rust behavior; S05 remains open. The pinned original has
not been captured for this input, so this record does not establish a matched
reference outcome or approve a compatibility deviation.

The source is [`native/pool.rs`](../../crates/tdns-resolver/src/pool.rs) and its
loopback and state tests in [`native/pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs).
The route key includes the resolver generation, question, route and checking
mode. A cold `Upstream` or `Bogus` result is retained for the configured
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
queried again after 11.25 seconds. That is related evidence, not a matched
observation of this new cold timeout case. The original's response, retry
timing and state for a matched cold timeout remain missing; compare them
before classifying a compatibility difference. The broader failed-zone and
ancestor-query rules in RFC 9520 §3.3 are not established by this per-question
cache.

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

This establishes candidate daemon behavior, not pinned-original behavior.
Before S05 acceptance, capture the pinned original twice on matched inputs,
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

## Default lifetime correction

The first candidate set `failure_secs` to one second by default. Reviewing the
pinned `CacheZoneManager` and its paired bad-cache expiry observation showed a
10-second default. The candidate default was corrected to 10 seconds, while
the daemon recovery test requests one second explicitly to exercise operator
configuration. On the corrected candidate, all nine native pool tests and the
daemon test passed; workspace all-targets Clippy with `-D warnings`, formatting
and `git diff --check` passed. This correction does not turn the related
DNSSEC observation into a matched cold-timeout comparison.
