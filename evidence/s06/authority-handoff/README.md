# Live S05/S06 handoff

The [replay at `c1ee97d7`](c1ee97d7-report.json.gz) verified 212 processes,
192 routes, 960 referral replies and four lifecycle trials. Local authority
publication exercises a different path from changing a recursive route or
trust anchor in place. The latter two controls remain open under Q040.

The [descriptor-reporting replay](2cb17e64-report.json.gz), [post-admission replay](7212323b-report.json.gz), [post-reload replay](1029825c-report.json.gz) and [prior replay](0ffdc971-report.json.gz) retain their original source checks.

## Earlier stock replay

The stock daemon completed 212 fresh processes across two passes at
`c6e0574f2beb7b3585e6dac37178bf4deaeeb381`. The
[portable report](report.json.gz) contains typed synthetic observations.
The [offline checker](../../../tools/reference/verify_authority_handoff.py)
checks the full schedule, recorded source, executable build, counters,
resource ownership and deadline order. Independent compatibility review
and full slice acceptance remain open.

## Shared work and resource reports

`S01-RESOURCE-001`, `S05-ADMISSION-001/002` and Q046 ran with resource
reporting disabled and enabled in each pass. One TCP caller started a
lookup. A UDP caller joined the held work. After an authority publication,
local DNS returned the new generation while the upstream remained held.
The TCP caller reached its 1,200 ms resolver deadline before the ingress
deadline. Its wait ended with correlated SERVFAIL and EDE 0. The surviving
caller retained the single worker and flight. A third caller then joined
using the released waiter slot. The two remaining callers received the
same fill from one physical upstream exchange.

Seven snapshots per trial covered idle, two waiters, cancellation, rejoin,
cache fill, exact-key expiry and replacement. Enabled reports showed one
worker and flight while held, waiter counts 2, 1 and 2, and no queued worker
acquisition. The cached entry charged 1,170 bytes. Expiry removed the entry
and its charge before the held replacement completed. Refill restored the
same charge. Shutdown retained the live cached entry and released all work
and waiter ownership. Disabled reporting emitted neither a budget frame
nor a shutdown resource sample. Both modes had the same resolver counts.

This schedule exercises cancellation at the resolver deadline. Immediate
TCP FIN detection while a request handler is awaiting resolution remains
outside this observation.

## Authority isolation and online publication

For Q048, `S06-LOCAL-001/002`, `S06-PUBLISH-001` and `S05-VIEW-001`,
both declaration orders tested a default namespace, overlapping IPv4
prefixes, an empty denied view and a permitted empty view. A matched empty
view did not fall back to default authority. The permitted recursive miss
made one cold peer exchange and remained warm. A second recursive lookup
started before publication and completed with its pinned result after
generation 2 became active. The next lookup used new local authority.
IPv6 loopback selected `::1/128` over `::/0`. Restart recovered the same
A records, SOA serials and exact persisted manifest bytes. IPv4-mapped
selection has separate [snapshot regressions](../../../crates/tdns-authority/tests/views.rs).

For Q049 and `S06-PUBLISH-001/002`, the live private control socket tested
abandoned previews, changed reviewed bytes, stale base generations, a
lost approval acknowledgement, two serialized competing approvals and
shutdown during an incomplete approval. The first competing writer
published. The second received the digest/base mismatch. A lost
acknowledgement left the approved generation durable and its retry was
rejected against the stale base. Missing or incorrect default and scoped
removal confirmations preserved the prior bytes and DNS answers. Exact
confirmations removed only the reviewed zones and survived restart.

Catalogue trials added and refreshed a member, rejected takeover of an
independent zone, rejected changed data at the same serial and the
ambiguous half-range serial, accepted serial rollover from 4,294,967,295
to zero, and removed the member after explicit confirmation. The
independent zone survived every step and restart.

## Q027 referral recovery on twelve native positions

Each pass ran 96 fresh daemons. Four upstream protocols, UDP, TCP, DoT
and DoH/2, each used default, conditional and named forwarding. Every
position tested omitted `stale_reply_ttl`, zero, 7 and 86,400 with stale
windows of 3 and 20 seconds. The frozen
[`S05-STALE-002` input](../../s05/resolver-stale-referral-inputs.json)
primed A at TTL 1 and returned an incomplete NS-only NOERROR on refresh.
A separate local authority answered during every daemon trial.

All 960 replies followed the five-phase sequence. Prime returned
192.0.2.1, then referral and backoff returned the same stale A with EDE 3.
Omission advertised the retry-derived TTL 10, with normal elapsed-time
decrement allowed on the following read. Explicit overrides advertised
exactly their configured TTL. Recovery returned fresh 192.0.2.9 at TTL 60,
then a warm read made no peer request. Each process made exactly three
physical peer exchanges. Five counter and ownership snapshots plus
shutdown reconciled the calls, refreshes, failure, cache charge and
quiescence.

The short window recovered after stale eligibility expired while retry
was still active. The long window recovered after retry expired while
stale data was still eligible. The checker uses the least favorable send
and receive endpoints to establish each order. The pinned original
incomplete-referral observation returned empty NOERROR. These Rust
results retain the pending `S05-STALE-REFERRAL` difference. No new
original-server transport comparison is claimed. Configured-TTL original
comparisons and invalid 86,401 rejection are recorded in the
[separate Q027 campaign](../../s05/stale-ttl-d465cf5e/README.md).

## Reproduction and excluded attempts

The executable was frozen by
[`native_stock_build.py`](../../../tools/reference/native_stock_build.py)
at `c6e0574f2beb7b3585e6dac37178bf4deaeeb381` using Rust 1.99.1,
locked offline dependencies and only the development fixture-root feature.
Its full runtime snapshot matches the producing commit. Later changes
through the capture commit affected documentation and development tools.
The executable digest is
`812b4ce71801a93a2e0a7747592dec9ef26e53e50fcc1b04042232b718905d95`.

Run the offline checks from the repository root.

```sh
python3 -B tools/reference/verify_authority_handoff.py
PYTHONPATH=tools/reference python3 -B -m unittest test_authority_handoff test_archive_qualification test_s05_followups
```

For a new capture, use a fresh output directory and a stock build whose
full runtime matches the current source. Python needs dnspython 2.9.2
and h2 4.3.0. TLS certificate generation uses OpenSSL.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn "$PY" -B -u tools/reference/capture_handoff.py --binary "$BUILD/tdnsd" --output "$OUT"
```

Capture runs in a distinct loopback-only network namespace. Private keys,
raw packet bytes, process logs and deployment configuration stay outside
Git. The committed summary contains synthetic public names and addresses,
hashes and typed observations.

The interrupted Rust test draft remains excluded. It stopped on private
directory mode, serial, RA, TCP cancellation and incomplete diagnostic
frame assumptions. A Python pilot exposed the same frame issue. The
reader now consumes through the final unmeasured-resource line before
accepting a reload acknowledgement. A DO-clear expiry pilot retained a
DO-capable sibling entry. The final retirement trial re-reads the exact
DO-capable key.

The first twelve-way concurrent matrix completed its forward pass and
stopped in reverse order when a conditional DoH/2 zero-TTL trial had an
unexpected peer count. That attempt overlapped a build while the host
was under memory pressure. The isolated trial passed. The final capture
uses six concurrent trials, asserts peer counts at every phase and
completed both passes without retries. The failed attempt supplied no
accepted rows. Standalone authority Rust tests also encountered the
existing isolated-package critical-section link failure. A workspace
build retry was interrupted during host memory pressure. These attempts
supply no passing Rust test claim. The live daemon observations and 27
offline mutation and integration tests passed.

## Native resource schema 4 requalification

Both complete passes were captured again after runtime commit `b272ca45`.
The producer is `ddabd54e`; the frozen stock build is `10cb0fa1`.
The current report supersedes the earlier runtime observations, which remain
recoverable from Git history. Resource samples require schema 4 and retain
separate expiry-reclaim and live-entry FIFO eviction counters. Exact-key
expiry uses generic removal and is outside the expiry-reclaim counter; a
zero here does not mean no entries expired. The counter covers scoped
pruning and admission-pressure reclamation.
Both new maintenance counters were zero throughout this schedule.

The full authority schedule was captured again at `c6e0574f` after the
Q046 multi-peer regression at `68dc24e0`. All 212 processes passed the
same source-bound checks. The rebuilt stock binary has the same SHA-256
as the earlier schema-4 build; its full crate-tree binding is refreshed.
