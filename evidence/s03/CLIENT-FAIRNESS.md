# Encrypted client admission

`S03-CLIENT-FAIRNESS-001` implements a shared client owner across DoT, HTTP/2
DoH, DoQ, HTTP/3 DoH and optional DNSCrypt TCP/UDP listeners. S03 acceptance
remains open. The pinned original has no matched observation of this new
configuration extension; its compatibility exception awaits independent review.

## Operator contract

The daemon has independent global limits of 128 connections, 128 requests and
128 resolver waiters across its encrypted listeners. Default per-client limits
are 16 connections, 16 requests and 8 resolver waiters. Override them separately
with `--encrypted-connections-per-client`, `--encrypted-streams-per-client` and
`--encrypted-resolver-waiters-per-client` (each 1–128). These options require an
encrypted listener. The established listener-local aggregate and resolver
worker, queue and waiter budgets also apply.

Identity comes from the kernel socket peer. Source ports do not create new
clients; IPv4-mapped aliases share a budget. IPv6 link-local interface scopes
remain distinct. Names, SNI, HTTP authority and ECS never identify admission
clients. Unencrypted DNS and dedicated trusted-PROXY endpoints retain their
existing admission behavior. Clients sharing a NAT address share a budget.

Connection admission precedes TLS/QUIC setup. Requests acquire separate seats;
DNSCrypt UDP uses request seats without a connection seat. Resolver waiters are
acquired only after warm and immediately usable stale-cache probes. Every
caller joining a shared lookup owns its own waiter; spawned shared workers do
not inherit the caller's task-local identity. A rejected waiter starts no new
upstream work. Global resolver budgets continue to bound those workers.

Ownership covers response writes as well as dispatch. RAII returns seats after
completion, rejection, cancellation, deadline and shutdown. An incomplete TLS
handshake holds a connection seat until its frame deadline. DoT retains its
existing pending-handler deadline behavior on a remote disconnect. Incoming
connection counts describe admitted handshake/application ownership; they do
not include OS TIME_WAIT or Quinn's internal post-close draining.

`kill -USR2 PID` writes a read-only, four-line `client_admission version=1`
snapshot to stderr. It reports registered live clients and, separately for
`connection`, `stream` and `resolver_waiter`, active ownership, total admissions,
global rejections and client rejections. Totals saturate at u64 maximum. No
addresses or query labels are emitted. SIGUSR1 transport diagnostics retain
their existing format. Rejection precedence is global before per-client when
both are exhausted; these counters describe the reason chosen at admission.

## Verification on Rust 1.99.1

The [source and run manifest](client-fairness/report.json) records the exact
changed file digests, lockfile, commands and observed pressure metrics. Its
parent is `74753050096a5bc50cec3c79334cfb76084411c6`; this is explicitly a
modified candidate, not coverage transferred from that parent. Raw build/test
logs remain under ignored `.reference/client-admission-*`.

| Check | Observation |
| --- | --- |
| Core admission tests | Seven cases cover independent global/client limits, mapped-address and scoped-address identity, separate waiter ownership, spawned-worker isolation, cancellation, bounded cleanup, validation, private snapshots and saturating totals. |
| Shared DoT/H2 sockets | Two held requests on two sockets cannot evade the client's request cap; an extra connection is refused. Another source receives a reply; held requests then complete. |
| Shared DoQ/H3 sockets | A held DoQ request prevents an H3 request from the same client. Another connection is refused, another source gets a correct reply, and the held DoQ reply completes. |
| Incomplete TLS handshake | A silent DoT socket consumes the same client's H2 connection allowance. Another source gets an H2 reply; frame expiry and shutdown reclaim ownership. |
| Native daemon resolver | A held DoT miss fills one client's waiter allowance. That client still receives a warm H2 answer; its next cold request is rejected without upstream work. Another source receives a cold answer. SIGUSR2 distinguishes waiter admissions from rejection. |
| DNSCrypt daemon feature | The same schedule rejects a saturated client's valid encrypted lookup and permits another source's valid lookup. Generated bundles and keys stay outside Git. |
| Workspace/default | 1,037 passed, 0 failed, 16 ignored across 91 targets. This preceded the added handshake regression; the final shared-socket target separately passed all three tests. |
| DNSCrypt daemon suite | 161 passed, 0 failed, 4 ignored across 16 targets. |
| Release pressure | Both observer controls and all four isolated protocols passed the unchanged 24-cycle thresholds. See below. |

The first handshake fixture used a DoT-only connector with DoH trust, so it
failed its expected rejection-counter assertion before opening a socket. The
corrected fixture uses `connect_doh`; all three socket cases pass. The original
failed log is retained separately. No runtime correction was needed for that
fixture error.

The pressure fixture explicitly supplies one connection seat and 16 request
seats, preserving its existing two waves of 16 streams per cycle. Its source
changed to use the shared-owner API; this is absolute resource qualification,
not a baseline/candidate speed comparison. DoT/H2/DoQ/H3 respectively consumed
180/200/270/450 ms process CPU, peaked at 8,260/9,748/10,068/10,632 KiB RSS and
sampled 2/19/22/23 tasks. All retained zero tasks after cleanup. The 5 s CPU,
96 MiB peak RSS, 16 MiB RSS growth and 32-task ceilings remain unchanged.
Measurements ran serially after builds and archive compression completed.

Transport socket tests use synthetic 12-byte echo payloads to isolate resource
ownership. They do not prove DNS semantics. The daemon cases separately parse
and verify complete DNS replies and independently count synthetic peer work.

## Shared NAT saturation and recovery

The focused [shared-NAT replay](client-fairness/shared-nat-recovery.json)
extends `S03-CLIENT-FAIRNESS-001` through the real daemon. Separate DoT and
DoH/2 connections use the same kernel peer address and share a one-waiter
client limit. A warm read still succeeds, a second cold request is refused
without upstream work, and a client from another address completes a cold
lookup. After the held request releases capacity, the original same-address
cohort retries the refused name, receives the full DNS answer, and generates
exactly the expected peer query. The test checks the waiter totals and that
the rejection count does not increase on recovery. With the DNSCrypt feature
enabled, it repeats the shared-address saturation and recovery through
DNSCrypt as well.

At base `a0210b19`, the updated daemon integration ran under Rust 1.99.1 with
the default feature set and with `dnscrypt`; both commands passed the focused
test. The record pins the test-source and lockfile digests. This is candidate
behavior evidence, not a matched original comparison: the retained original
does not expose the new cross-listener client owner. The `S03-CLIENT-FAIRNESS`
deviation and independent review remain pending, and this result does not
close S03 acceptance.

## Remaining qualification

New admission, CLI, TLS/QUIC dispatch and resolver gates are critical and
structurally unmeasured. Historical candidate pairs confer no credit on these
changed occurrences. Refresh the compiled inventory, release/source mapping,
condition classifications and actual isolated pairs, retaining unsupported
sites. No overall MC/DC percentage is established.

Repeat source-pinned S05 waiter, view-isolation and cache-pressure campaigns
after the runtime settles. The incoming lifecycle replays are historical for
their own recorded source until refreshed. Q045, original comparisons and
independent review remain open; the implementation agent grants no independent
approval. TLS first-flight improvement and controlled UDP batching evaluation
remain separate work items.

After merging `4402e2e5`, the complete reference-checker discovery ran 1,051
tests and reported 228 failures and 58 errors. These include stale runtime,
source-region and observer-input bindings: historical coverage and replay
fixtures no longer match current files, so mutation assertions can encounter a
freshness rejection before their intended invariant. This is not a passing
reference suite. The default evidence verifier also rejects the older waiter
retry replay because the runtime differs. Preserve both failed logs and refresh
the affected evidence; do not remove the freshness guard to make it pass.

The six changed lifecycle/view/cache checker modules separately pass 93 tests
after their mutation tests explicitly select historical validation. Five new
controls simulate a changed HEAD and require default qualification to reject
it. Historical validation still checks the exact recorded commit, source
snapshot, observations and metadata; it grants no current-runtime credit.
`verify_evidence.py` continues to use current qualification by default.
