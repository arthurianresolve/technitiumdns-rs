# Original resolver admission at one-worker capacity

`S05-ADMISSION-001` and the local-answer portion of `S05-ADMISSION-002`
(Q025) have a paired live reference for the pinned server's resolver task
pool. The runner chose one CPU from its existing
affinity mask for the isolated process. It verified that the .NET runtime
reported one processor and configured `MaxConcurrentResolutionsPerCore = 1`.
The server then reported one worker and a 50-entry queue. This changed only
the disposable capture process, not the host affinity or toolchain defaults.
[Inputs](resolver-admission-inputs.json) · [Paired reference](resolver-admission-reference.json)

A synthetic UDP forwarder first answered `warm.lab.example.com` with
`192.0.2.3`, TTL 60. A separate local primary zone served
`local.fixture.example` with `192.0.2.4`, TTL 60. The forwarder then held
the reply for `held0.lab.example.com` while 50 distinct names entered the
resolver queue. Reflection over the original
task pool's bounded channel reader measured 50 queued items alongside 51
entries in the original task registry. The peer received one question for the
active worker and no additional question during the 50 ms quiet window at
capacity.

| Request at capacity | Original observation |
| --- | --- |
| Warm cached name | `192.0.2.3`, TTL 60, in 1–2 ms; zero new peer questions. |
| Local authoritative name | `192.0.2.4`, TTL 60, AA set, in 2–3 ms; task map stayed at 51 and queue occupancy at 50. |
| Same name as the held worker | SERVFAIL with EDE 0, “Waiting for resolver. Please try again.” after its own 1,000 ms client timeout; the task count stayed 51. |
| Same name over TCP | SERVFAIL with the same EDE 0 after its own timeout; the TCP frame and DNS message were checked separately. |
| Next distinct name beyond the 50 queued keys | No client reply through a 1,300 ms observation window; the task count stayed 51 and queue occupancy stayed 50. |
| After the held peer reply and 50 queued peer replies | Task count and queue occupancy returned to zero. Retrying the dropped name reached the peer and returned `192.0.2.1`, TTL 60. |

Two paired captures in four independent server processes (`1041135`,
`1041160`, `1041234`, `1041268`) produced identical normalized records.
The replacement report adds the local and TCP observations; every field
shared with the prior paired report matched exactly. Queue fill took 7–9 ms;
the overflow socket observed no response for 1,301–1,303 ms.
The later retry on that socket was a positive observer control. The comparator
decoded the client and peer packets, checked all 50 distinct queued peer
names and their flags, and rejected nine
controls: a missing queue observation, false overflow drop, changed warm or
local answer, hidden occupied task or queued item, changed TCP frame length,
an occupied task after cleanup and reused process. Raw packets, ports and
precise timings remain under `.reference/`. Loaded assembly
digests are checked before capture and bound in the offline report.

The pinned server [constructs the pool](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L6241-L6249)
with 50 queued tasks per worker, and its [full-queue branch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5023)
drops the request. The local fixture uses the pinned
[primary-zone record setter](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2350).
The standalone Rust worker trial currently refuses a distinct miss as soon
as its one-worker limit is occupied. Its cache-first
wrapper can serve a warm hit at that limit. The queue and drop difference
needs a reviewed disposition before production resolver selection.

This capture uses one policy view, mostly UDP clients, and one TCP waiter.
The [cross-view capacity capture](RESOLVER-VIEW-ADMISSION.md) observes both
view arrangements and a same-view TCP disconnect at the full queue.
Encrypted clients, all-waiter cancellation, queue
and waiter peaks in a production Rust resolver,
and a Rust candidate client-wire comparison remain unverified.
The local answer will be repeated against the real Rust authority in S06.
Q025 and S05 stay open.

## Rust candidate declared-byte boundary

The production resolver's positive-cache charge now includes the fixed
`CacheKey<QuestionKey>` structure in addition to retained query and answer
sizes and the name bytes. In
`s05_admission_001_byte_limit_rejects_cache_without_losing_client_answer`, a
one-byte declared cache budget rejected both admissions. Two sequential
new-ID client requests still each received the controlled peer's A answer;
the peer observed two requests and the cache held zero entries after each.
This verifies rejection without response loss under a declared byte cap.
It does not measure allocator overhead, hash-table capacity or resident
memory, and it does not resolve the original queue/drop differences above.

## Rust candidate work admission

The production resolver now reserves one active permit or one of 50 queued
permits per active slot for each distinct admitted key. These permits are
shared across peers and policy views. A caller has a separate waiter permit
and deadline; losing that caller does not release an in-flight worker's queue
position. When queued work gets an active permit, its four-second upstream
budget starts then. Warm cache hits bypass both work and waiter permits.

The controlled
`s05_admission_001_fifty_queued_keys_bound_work_and_drain_after_release`
test holds one peer request, observes `active=1, queued=50`, and checks that
the peer sees no queued question during the hold. A warm hit succeeds. A
second caller for the held key joins without adding work and expires under
its own deadline. A distinct overflow key gets typed `Busy` and sends no
peer request. After release, all 50 queued keys reach the peer and complete;
the overflow key succeeds on retry. The separate
`s05_admission_001_queued_worker_starts_peer_budget_after_active_timeout`
test leaves both callers timed out, waits for the active worker's four-second
deadline, then observes the queued worker's peer query and a later warm hit.

The dispatcher now distinguishes a capacity drop from a resolver failure.
`ConfiguredResolver` maps typed `Busy` to `Drop`; the dispatcher emits no
packet for that outcome, while a generic failure still produces `SERVFAIL`.
Controlled tests check the mapping under a held peer, no dispatcher output
while busy, peer release and retry. The earlier library and adapter trials
used different saturation profiles; the daemon trial below now exercises the
one-active, 50-queued work boundary through the DNS listener.

These are synthetic Rust candidate observations. The daemon currently uses
64 active slots, 3,200 queue positions and 256 simultaneous caller waiter
permits by default. `--resolver-active` and `--resolver-waiters` now permit
bounded lower values without changing the default. The fresh-daemon
`s05_admission_001_daemon_one_active_fifty_queued_drop_and_recover` test
in the [daemon admission suite](../../crates/tdnsd/tests/resolver_admission.rs)
configures one active slot and 128 waiters. It holds the first lookup, sends
50 distinct names from separate loopback client addresses, and observes no
new peer packet during the capacity window. After sending a 51st distinct
name, its client receives no reply in a 200 ms window. Releasing the held
peer yields exactly the 50 queued names at the peer, with no overflow name;
all 51 admitted clients receive their own answers. The overflow socket has
no reply in a second 200 ms window, then retries successfully through one
new peer request. Expected queue size, answer and drop status come from the
pinned reference fixture and report, not from candidate output. The daemon
test does not measure internal task or queue occupancy, and its two short
no-reply windows do not reproduce the original 1,300 ms observation window.
The separate
`s05_admission_002_daemon_waiter_cap_preserves_warm_hits_and_retry` test
configures two active slots and one waiter. A held miss occupies that waiter;
the warm cached name still returns the pinned A answer with zero peer queries,
while another cold name yields no client reply and no peer query in the bounded
observation windows. After the held request finishes, the excluded name
retries successfully. The original reference did not measure an independent
waiter cap, so this is a candidate-only resilience result. A later
[paired original three-caller probe](RESOLVER-WAITER-CAP.md) measured one
held same-key task, zero queued work, three sockets without replies, one
peer request and three eventual A answers. It establishes a bounded shared
outcome. Its [exact-packet Rust pair](resolver-waiter-cap-native-pair.json)
repeated the bounded client and peer result in two isolated daemons with
seven controls. The original client deadline was 3000 ms and the candidate
used its maximum 2900 ms; both held the peer for 150 ms. Internal waiter
attachment and saturation remain unobserved.
The invalid-limit startup control initially failed because its assertion
expected “requires” while the daemon correctly reported “require”; correcting
that test expectation produced a passing run. The first waiter-cap trial also
failed when a constructed non-absolute query name was compared to its decoded
absolute DNS name; the test now constructs the absolute name before sending.
`--dns-request-timeout-ms` now configures the ingress deadline, including the
limits supplied when DoH3 and DoQ listeners bind. The default remains three
seconds. The new
`s05_admission_001_daemon_udp_and_tcp_waiters_use_one_second_deadlines`
test uses the pinned 1,000 ms value with one active worker. Two UDP clients
and one TCP client send the same EDNS A question at staggered times. Each
receives SERVFAIL with the pinned EDE 0 code and text after its own deadline;
the peer sees one question and no retry during the hold. After all three
callers expire, the worker accepts a late controlled answer and a fresh UDP
client reads it warm without another peer query. The test passed in five
additional independent daemon runs. The QUIC deadline setting is wired at
listener construction but has no dedicated timed packet replay yet.
The combined
`s05_admission_001_combined_one_second_full_queue_schedule` test now primes
the pinned warm name, holds `held0`, sends 50 distinct queued names, and
checks a warm hit without peer work at capacity. Same-key UDP and TCP waiters
receive the pinned SERVFAIL and EDE 0 fields after their one-second deadlines.
The next distinct name receives no reply throughout the pinned 1,300 ms
observation window. Once the held peer is released, exactly the 50 queued
names reach that peer with the expected RD, CD, EDNS and source attributes;
the excluded name then retries and receives the pinned A answer. Four fresh
daemon runs passed. Queue clients' timeout replies are candidate-only checks:
the pinned report records their upstream names and queue state, but does not
include each queued client's response packet. The daemon test also cannot
read the internal task map or queue occupancy, and its packet assertions do
not constitute a byte-for-byte response comparison. The local authoritative
hit awaits the S06 backend, and measured peak memory remains open.
The first strict Clippy run flagged two range loops that indexed the client
sockets; the corrected run uses iterators and passes with warnings denied.
A separate 256-caller waiter cap can also drop a cold request before the 3,200-position
work queue fills; neither pinned original trial measured that independent cap.
[S05-WAITER-CAP](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
records the bounded-memory choice for review. Q025 and S05 are not accepted
from these tests. The [cross-view daemon trials](RESOLVER-VIEW-ADMISSION.md)
now cover both full-queue directions; internal queue state, all-waiter
cancellation and original waiter saturation remain to be reconciled.

The daemon also defaults to 16 concurrent ingress requests per kernel peer,
before the resolver queue. In
`s05_admission_001_default_per_peer_ingress_cap_precedes_work_queue`, 17
distinct same-source UDP clients sent cold names while one peer request was
held. One request received no reply or upstream query; the held request and
15 queued names completed, and retrying the excluded name succeeded. This
candidate observation passed in four daemon runs. The pinned original admitted
51 tasks from one `/32` client address. The Rust default is an intentional
resource-bound deviation, recorded as
[S05-INGRESS-PEER-CAP](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The explicit `--dns-slots-per-peer 64` setting permits the matched cross-view
replay; the range extends to the overall 128-slot listener bound. Independent
review of this default remains open.

```sh
bash tools/reference/capture_resolver_reply.sh --admission
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_admission
cargo +1.99.1 test --locked --offline -p tdnsd --test process rejects_invalid_resolver_limits_before_readiness
cargo +1.99.1 test --locked --offline -p tdnsd --test process rejects_invalid_dns_ingress_limits_before_readiness
```
