# Original resolver signed stale refresh

> Historical observations. The [S05 exit review](EXIT.md) records the subsequent daemon results and remaining limits.

For `S05-STALE-001` and `S05-STALE-002` (Q027), a development-only Technitium
server used its UDP conditional forwarder and DNSSEC validator in a private
loopback namespace. The synthetic peer used one Ed25519 chain for both the
initial A RRset at `192.0.2.1` and the replacement at `192.0.2.2`. The runner
loaded a fresh synthetic root trust anchor and checked four loaded assembly
digests. The peer signed the initial RRset with a one-second TTL and the
replacement with a 20-second TTL. In the two bogus-refresh controls it
altered one byte of the replacement signature. [Inputs](resolver-signed-stale-inputs.json) · [Paired reference](resolver-signed-stale-reference.json)

The cache observer waited for the initial `Secure` A record to leave the
fresh cache and confirmed that it remained eligible for stale use. The peer
observed and held the first refresh A request. In late cases the client
received its first reply before the runner released the peer. In the early
case the runner released the peer on observing the request. The short wait
was 750 ms, the stale window was 20 seconds, the stale answer TTL was 30
seconds and the failed-refresh expiry reset was 10 seconds. Signature validity
extended beyond these cache times.

| Refresh | First client reply | Cache after the refresh and two subsequent replies |
| --- | --- | --- |
| Late, valid signature | Old A and original RRSIG, TTL 30, AD set, EDE 3 | New A and replacement RRSIG, TTL 20, AD set, no EDE. Fresh secure record. |
| Early, altered signature | Old A and original RRSIG, TTL 10, AD set, EDE 3 | Original secure record and RRSIG, TTL 10, AD set, EDE 3. Expiry reset was set. |
| Late, altered signature | Old A and original RRSIG, TTL 30, AD set, EDE 3 | Original secure record and RRSIG, TTL 10, AD set, EDE 3. Expiry reset was set. |

Every stale EDE 3 carried `lab.example.com RRSIG IN`. The two next reads
used CD clear and CD set. Their answers, TTLs and AD agreed, and the reply CD
matched the request. The original validator made eight peer requests for the
cold lookup. It made exactly one more A request to refresh, reusing the
cached chain. Each next read observed zero additional requests through a
50 ms quiet window. The elapsed time records remain in the raw capture.

Independent decoding checked the wire AD and CD bits, question, address,
TTL, RRSIG signer and original TTL, plus EDE. Comparing raw signatures
within each process distinguishes retained signatures from the replacement.
The submitted record stores the resulting generation and metadata.
Processes `877664`, `877719`, `877785` and `877839`, `877893`, `877946`
matched. Processes `879181`, `879379`, `879612` and `879893`, `880259`,
`880397` reproduced the comparison byte for byte. The verifier rejected loss
of the refreshed answer, a changed AD bit, a changed stale signature, a
hidden expiry reset and reuse of a process.

## Rust replay and signature expiry

The standalone Rust profile used the same signed loopback workload and the
pinned Hickory validator. It disabled the adapter response cache and sent the
validator's secure A and covering RRSIG through the bounded stale worker.
All 12 client replies matched the original's address, RCODE, AD, CD, TTL,
RRSIG generation and EDE. With CD set, the next read exercised the same
already validated cache entry. Upstream validation-disabled routing has its
own [validation trial](RESOLVER-VALIDATION.md).

The worker published the new signed generation on valid refresh and retained
the old generation with a separate retry deadline after validation failure.
The late refreshes kept an active worker after the caller received stale
data. Hickory's eight prime requests used a different delegation order and
sent upstream CD clear. It reread the child DNSKEY on refresh. Early failure
used two peer requests including one A. The held cases used four including
three A attempts. The original used one A request per refresh and sent
upstream CD set. Both observed zero requests on the final reads.

A Rust-only control advanced the cache clock to the original signature's
expiry while the record was still inside the stale window. The worker
evicted it, waited beyond the short wait for the fresh signed replacement,
then served that replacement from cache. Cache publication, reads and wire
finalization bound authenticated TTL by the remaining signature lifetime. A unit test
covers the inception and expiration boundaries across serial-number wrap.
Offline comparator regressions reject a lost AD bit, an expired signature
served as stale data and a falsely reported warm peer request.
[Candidate observations](resolver-spike-signed-stale.json) · [RFC 4035 §5.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3)

Q027 remains open for review of the signature-expiry policy and the measured
upstream differences. The matched wire results cover authenticated A RRsets
in the standalone forwarding probe.

## Nondefault failed-refresh interval, 17 December 2026

The follow-up [input](resolver-signed-stale-retry-inputs.json) changed only the
first client ID from 23800 to 23900 and the failed-refresh expiry reset from
10 to 15 seconds. The original source heads and four loaded assembly digests
were rechecked by the capture runner. The [normalized reference](resolver-signed-stale-retry-reference.json)
records six independent server processes: 2625637, 2625696, 2625751 and
2625810, 2625872, 2625928. All three scenarios matched across process sets;
the five comparator negative controls were rejected. The input and result
SHA-256 digests are respectively `57a5346428d6dd475e34dae0cb9eada76aab22d075ba0c0c2fed1983915efb6d`
and `87e5529e213d2883ee1caf1ce97001391a4c4087ef9ff23fb3437523bc4e2d12`.

The valid late refresh still returned the old signed answer at TTL 30 and
published the replacement at TTL 20. Both bogus refreshes retained the old
signed answer with TTL 15 after failure; the early first reply also carried
TTL 15, while the late first reply carried TTL 30. AD, CD, RRSIG generation,
EDE and peer query counts matched the 10-second run. The current decoder
records `dnssec_ok: true` for each reply; the older frozen report omitted this
field. A fresh default capture matched every older field. Offline verification
checks the exact pairwise difference, rather than deriving the original
expectation from the Rust replay.

An initial 5-second input failed before a DNS query: the pinned original
setter raised `ArgumentOutOfRangeException` because it requires 10–900
seconds. Its failed raw run remains ignored at
`.reference/resolver-signed-stale-retry-runs/run.DVoKjt`. At this candidate
revision Rust accepted 1–300 seconds through the shared `failure_secs`
setting. This configuration-bound difference needed a separate review; it is
not evidence that the original answered a 5-second query.

The 15-second input then passed twice through `replay_daemon_dnssec.py`, each
time in a new network namespace. The native daemon matched all twelve client
replies across the three scenarios, including the 15-second failed-refresh
TTL and warm reads. Upstream peer counts remain separately reported because
Hickory's validation path sends different queries. The second raw replay is
ignored at `.reference/resolver-signed-stale-retry-runs/daemon-replay-b.stdout`.
This narrows Q027 but does not close it: signed AAAA was still uncaptured at
this point, and independent review and broader integrated acceptance remain
outstanding.

## Signed AAAA stale refresh, 17 December 2026

The [AAAA input](resolver-signed-stale-aaaa-inputs.json) changes the A fixture's
question and address family to AAAA and `2001:db8::1` / `2001:db8::2`, plus
separate scenario names and IDs. It retains the one-second prime, 20-second
replacement, 20-second stale window and 10-second failed-refresh reset. The
pinned original was captured in six independent server processes: 2642008,
2642064, 2642118 and 2642172, 2642226, 2642283. The [normalized result](resolver-signed-stale-aaaa-reference.json)
matched in both sets of three; all five negative controls were rejected. The
input SHA-256 is `58f51d3f020705f9b627176bc946ea595e06bcda03c188f8d185d811dfe17de6`;
the result SHA-256 is `fe6bcf23437203ac7beb6aa65fae3758910f169e0fd61798b2265e02920d0af8`.
The capture runner rechecked both upstream source heads before the trial set
and the four loaded assembly digests in each process.

The original's valid late refresh served old AAAA plus covering RRSIG at TTL
30 with AD and EDE 3, then published the replacement AAAA at TTL 20. Both
bogus refreshes retained the old authenticated AAAA, reset its expiry to 10
seconds and kept the old signature. Early failure returned TTL 10 on the first
reply; late failure returned TTL 30 before release and TTL 10 on both later
reads. Each trial made eight prime and one refresh peer requests, followed by
no additional requests on the final reads. A repeat of the A capture after
the generalized observer and comparator changes also passed all three trials
and five controls.

The Rust daemon replay matched all twelve client replies in each of two
fresh network namespaces, including AAAA bytes, RRSIG covered type 28,
signature generation, AD, CD, TTL and EDE. The Rust validator made ten peer
requests per trial in this topology, versus nine in the original; this is a
measured backend peer-work difference. Raw runs remain ignored under
`.reference/resolver-signed-stale-aaaa-runs`. Q027 remains open for independent
review of signed expiry, peer work and the configuration-bound difference,
plus current integrated acceptance. The measured directly covered AAAA case
is no longer an unobserved compatibility risk.

## Separate stale retry interval, 17 December 2026

The native resolver now exposes `stale_retry_secs` independently from
`failure_secs`. A failed refresh of a retained answer sets the retry deadline;
a cold resolution failure still enters the bounded failure cache. The
default for both remains 10 seconds. The stale setting accepts 10–300
seconds, so the pinned original's 5-second rejection and 10- and 15-second
client results can be represented without changing the RFC 9520 cold-failure
cache range of 1–300 seconds. The daemon replay runner sets `failure_secs`
to one second and passes the reference `expiry_reset_ttl` into
`stale_retry_secs`, exercising independent settings through the daemon.

The original setter permits 301–900 seconds. Rust deliberately rejects this
range: [RFC 8767 section 6](https://www.rfc-editor.org/rfc/rfc8767.html#section-6)
recommends that a failed-refresh recheck interval be no more than five
minutes, and [RFC 9520 section 3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2)
limits resolution failure caching to five minutes. This upper-bound difference
remains in the compatibility register for independent adjudication. The
new setting does not resolve the measured validation peer-work difference or
the signed-expiry review, so Q027 and integrated S05/S06 acceptance stay open.

At the working tree based on `b9830fc`, Rust 1.99.1 ran all 88 resolver tests
successfully, including a retry-deadline test at 10, 15 and 300 seconds
with an independent one-second cold failure deadline. Configuration rejects
stale retry values 9, 301 and 900. `verify_evidence.py` passed 206 checks and
`check_api_plan.py` reported 287 consistent pairs. Two full
`replay_daemon_dnssec.py` processes exited successfully in separate
unprivileged user and network namespaces, each with a fresh synthetic peer.
They checked the original A and AAAA signed stale cases, the 15-second retry
case, signed-expiry control, mixed algorithm cases and the wider DNSSEC matrix.
Two further full replay processes passed after setting `failure_secs=1` in
the signed stale cases. They retained the 10- and 15-second stale retry
results and the signed-expiry control while exercising the separate cold
failure interval through the daemon config.
The replay still measured ten native peer requests versus nine original
requests per signed stale trial. The synthetic TLS peer printed close-notify
EOF diagnostics after completed exchanges; no client comparison failed.

Reproduce the candidate replay on a host that permits unprivileged user and
network namespaces:

```sh
set -euo pipefail
cargo +1.99.1 build --locked -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
outer=$(readlink /proc/self/ns/net)
for pass in 1 2; do
  timeout 120 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
    exec python3 -Bu tools/reference/replay_daemon_dnssec.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"
  ' sh "$outer"
done
```

```sh
bash tools/reference/capture_resolver_validation.sh --stale
bash tools/reference/capture_resolver_validation.sh --stale-retry
bash tools/reference/capture_resolver_validation.sh --stale-expiry
bash tools/reference/capture_resolver_validation.sh --stale-aaaa
bash tools/resolver-spike/run.sh --signed-stale
python3 tools/reference/verify_evidence.py
```

## Original signature-expiry observation, 17 December 2026

The [pinned input](resolver-signed-stale-expiry-inputs.json) uses the same
signed A workload with a ten-second initial RRSIG. The development-only
runner waits 10.2 seconds after priming, then holds the replacement A at the
peer. Its independent wire decoder compares the initial RRSIG expiration
with the first query's Unix time. In both isolated original-server processes,
the first query occurred **one second after** that expiration. The probe
waits 900 ms, beyond the configured 750 ms stale wait, before releasing the
peer. The first client reply was already complete at that probe.

The original returned the old `192.0.2.1` and its expired RRSIG with AD set,
TTL 30 and EDE 3. It had made eight cold peer requests and one held refresh
request. After release it published the fresh `192.0.2.2` and its new RRSIG;
the next CD-clear and CD-set reads added no peer work. Cache snapshots still
labelled the old record `Secure` and stale-eligible. The two normalized
[observations](resolver-signed-stale-expiry-reference.json) agreed across
processes 2764491 and 2764968. Five comparator negative controls were
rejected. The original source heads and four loaded assembly digests were
checked by the capture runner. Input SHA-256 is
`57808dfd6df9346bb2945fe069f94f51f85a1a9c57404e73ed2003dda8e48258`;
normalized report SHA-256 is
`b1700917ebae2623ef765e3e0c5dd35f15ac46831d2d886c96b45e0837832271`.
Raw process logs remain ignored in `.reference/resolver-signed-stale-expiry-runs`.
The completed capture command was then rerun with fresh processes 2766512
and 2766646. Their signature-expiry margins were one and two seconds;
their normalized trial, input digest and assembly provenance matched the
frozen report, and all five controls were rejected again.
The older `--stale` capture was also repeated in six fresh original-server
processes. Its normalized result matched the frozen report after removing
the comparator's subsequently added `dnssec_ok: true` field; this was a
report-schema addition, not a changed original answer. The current Rust
1.99.1 daemon build with `tdns-resolver/fixture-roots` passed the isolated
signed-stale replay, including the expiry control. It observed eight cold
and two refresh peer requests in that control, then returned the fresh
generation without stale EDE. The first attempted replay used the ordinary
build and stopped at fixture-key admission; that failed harness observation
is retained under `.reference/resolver-signed-stale-expiry-runs/daemon-replay-current.log`.
The corrected run is in `daemon-replay-current-corrected.log`. This does not
remove the measured original/Rust upstream request-count difference.

The pinned source explains the observed result: [CacheZone.ValidateRRSet](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L97)
checks `DnsResourceRecord.IsExpired(serveStale)`, whose [implementation](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecord.cs#L521)
uses record TTL and stale state. [CacheZoneManager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L348)
then appends stored RRSIGs and [sets AD](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L1106)
from the stored `Secure` status. This is a source-level explanation of the
measured expired-signature reply, not a substitute for the paired capture.

The focused daemon replay now loads and validates the new frozen original
expiry report directly. It confirms the original's first held reply used
the expired prime generation, then requires Rust to wait and return the
report's independently captured fresh generation. Two current isolated
replays passed all four signed-stale scenarios. A separate isolated replay
also passed the nondefault retry and directly covered AAAA siblings. Logs
remain ignored under `.reference/resolver-signed-stale-expiry-runs` as
`daemon-replay-direct-reference-{a,b}.log` and
`daemon-replay-sibling-reference.log`.

The one extra Rust refresh request is a DNSKEY lookup in the measured peer
sequence. The [forwarder adapter](../../crates/tdns-resolver/src/backend.rs)
sets Hickory 0.26.4 `ResolverOpts.cache_size` to zero, leaving the
project-owned response cache responsible for client answers. In the pinned
Hickory source, `DnssecDnsHandle::verify_default_rrset` looks up the RRSIG
signer's DNSKEY when a changed answer misses its validation cache; the
validation cache stores RRset proof results, not a reusable DNSKEY answer.
The resulting fresh DNSKEY lookup explains the ten-versus-nine peer count
for this trial at source level. This is not a measured counterfactual for
enabling Hickory's response cache. Such a change could also suppress the
refresh or alter TTL, view and stale behavior; retain the measured count
until a narrowly scoped key-reuse design and independent replay prove an
improvement without changing those contracts.
The focused replay now asserts that each two-request refresh contains exactly
one address lookup (A or AAAA) and one DNSKEY lookup. Isolated A, nondefault
retry and AAAA replays passed with this assertion at the current candidate.

The Rust candidate already evicts the expired signed stale entry and waits
for a fresh validated reply. This is a deliberate client-answer difference,
tracked as `S05-STALE-SIGNATURE-EXPIRY`. [RFC 4035 §5.3.1](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3.1)
requires an RRSIG to be inside its validity interval for authentication;
[§5.3.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3.3) bounds
the authenticated TTL by the remaining signature lifetime. Retaining AD on
the expired original reply cannot make that old RRset authentic at the time
of delivery. Independent review of this deviation, signed forms beyond the
direct A and AAAA controls, upstream request counts and retry limits remain
open under Q027. This capture does not accept S05/S06.

The full Rust 1.99.1 `tdns-resolver` package passed 88 tests. Focused Clippy,
formatting, the 206-check offline verifier and the 287-pair API plan checker
also passed at this candidate worktree. DNSCrypt decision evidence freshness
remained current.
