# Minimized negative replies across names and types

For MI-022, Q044 and `S05-NEG-MINIMIZED-001`, four fresh daemons each answered
13 questions on one cache. The existing sibling still resolved after both a
nearby NXDOMAIN and its own NS NODATA. All 32 warm reads preserved the
signed data with zero upstream requests.

The [original failure and fix](../RESOLVER-MINIMIZED-NXDOMAIN.md) cover the
SERVFAIL regression and the wider algorithm matrix. The [pinned Technitium
capture](../resolver-negative-proof-reference.json) supplies the checked A
denial, AD, signed SOA and signed NSEC at the apex. Its forwarded trial ends
without the adjacent questions. The following iterative sequence is a Rust
regression. Original iterative peer counts and adjacent cache state are unknown.

## Cache replay

The [collector](../../../tools/reference/capture_minimized_cache.py) at
`f9919b53` used the [stock build](../../../tools/reference/native_stock_build.py)
from `e667064a` with identical runtime inputs. Each process used a new
Ed25519 chain, four UDP authorities in an isolated loopback namespace,
and alternating clients on 127.0.0.31 and 127.0.0.32. Validation ran off,
on, on and off. The root trust anchor and private keys were generated in
memory. The collector verified the DNSKEY and DS chain and checked signatures
on the serialized leaf data and every client response independently with
dnspython. All queries requested DNSSEC records. Only validated answers set AD.

The signed apex NSEC ends at `z.lab.example.com.` and covers both
`absent.lab.example.com.` and the wildcard. The endpoint exists and has
A, RRSIG and NSEC. Its next owner is `zz.lab.example.com.`, the name server
for the fixture. The SOA and both NSECs have 60-second TTLs.

| Client question under lab.example.com | Result | Cold peer requests with validation off / on | Subsequent warm reads per process |
|---|---|---:|---:|
| absent A | NXDOMAIN with apex proof | 4 / 11 | 2 |
| absent AAAA | NXDOMAIN with apex proof | 1 / 2 | 1 |
| z NS | NOERROR with exact NSEC and no NS | 2 / 3 | 2 |
| z A | Signed 192.0.2.77 | 2 / 3 | 2 |
| z AAAA | NOERROR with exact NSEC and no AAAA | 2 / 3 | 1 |

Every first read was followed by an immediate repeat. The final three
questions revisited absent A, z NS and z A in that order. Both absent
types stopped at the minimized NS lookup. The first AAAA lookup made its
own NS request. For z NS, the peer observed two NS requests, one while
minimizing and one for the requested type. For z A and z AAAA it observed
NS followed by the requested type. The validating path also looked up
the leaf DNSKEY on each cold read and the remaining chain on the first read.
These observations set a regression baseline for cold work. They do not
establish an optimal request count or a performance advantage.

The [report](report.json.gz) records 52 resolver replies, 52 interleaved
local authority controls and 66 physical exchanges. Each process finished
with five answer entries, no failure entries, no active workers, flights
or waiters, and no evictions. The outer cache charge stayed fixed on each
warm read. The [offline checker](../../../tools/reference/verify_minimized_cache.py)
checks peer order, question identity, signature digests, TTL bounds,
cumulative counters and ownership through shutdown. Internal delegation
cache occupancy was outside the observation.

## Decision evidence

The [collector](../../../tools/decision-coverage/s05_minimized.py) at
`f9919b53` recorded the [compiled paths](decisions.json.gz) twice per case.
Each profile had one isolated request or translation and a separate ordinary
Rust 1.99.1 control. The default-feature resolver library tests used an
[appended test module](../../../tools/decision-coverage/s05_minimized.rs)
in an archived copy of the workspace. The fixture-root daemon used the
unaltered [backend](../../../crates/tdns-resolver/src/backend.rs).
Nightly 2026-11-09 used condition instrumentation at optimization level zero.
The recorded compiler, binary hashes, source spans and symbols identify
each build. The two builds have separate occurrences. No native LLVM MC/DC
records were emitted. The proposals below use reconstructed branch counts.

The case prefix is `S05-NEG-MINIMIZED-001/`. Each labelled evaluation ends
in `-1` or `-2` for the two runs. A dash in a path means a mapped counter
observed zero true and zero false evaluations. An unentered function is
reported separately. T and F denote one true or false evaluation.

| Adapter case | M1 matching path | M2 rebind guard | Asserted outcome |
|---|---|---|---|
| adapter-exact | T---- | TT | NS NODATA preserved |
| adapter-nodata | FF--- | TF | Reject NS NODATA for A |
| adapter-nx | FTTTT | TT | Return NXDOMAIN for A |
| adapter-type | FTF-- | TF | Reject AAAA denial for A |
| adapter-owner | FTTF- | TF | Reject sibling NS denial |
| adapter-class | FTTTF | TF | Reject CH denial for IN |
| adapter-timeout | Unentered | F- | Return upstream failure |

The rule is `unique-cause-compatible/minimized-v1`. The inputs printed before
each translation retain both queries and the response code. The callable
matching result is observed by the caller's second counter. The assignment
body independently identifies the guard outcome.

| Proposed pair in each repeat | Target and fixed non-target values |
|---|---|
| M1.1 exact / nodata | Exact question. Both supply NS, NOERROR, identical owners and IN. |
| M1.2 nx / nodata | NXDOMAIN. Both ask A and receive NS for the same owner and class. |
| M1.3 nx / type | NS type. Both differ from A and have NXDOMAIN, the same owner and IN. |
| M1.4 nx / owner | Owner. Both ask A, receive NS and have NXDOMAIN and IN. |
| M1.5 nx / class | Class. Both ask A and receive NS NXDOMAIN for the same owner. |
| M2.2 nx / nodata | Matcher result. Both errors contain NoRecordsFound. |
| M6 daemon-0-nx / daemon-0-exact | The singleton selects NXDOMAIN or NOERROR. Each run enters the direct guard and one response arm. |

M1 spans [980–984](../../../crates/tdns-resolver/src/backend.rs#L980-L984).
Its skipped non-target values are proposed only for fixed, immutable query
fields and the supplied Boolean. Independent review must confirm the
short-circuit rule. M2 spans [991–996](../../../crates/tdns-resolver/src/backend.rs#L991-L996).
M2.1 remains open because a timeout supplies no negative record for
the skipped matcher. M3, the response-code comparison at line 995, has
no separate branch counter.

In the daemon cases, 0 and 1 designate validation off and on. Both
`daemon-0` cases and `daemon-1-exact` entered the
[direct negative guard](../../../crates/tdns-resolver/src/backend.rs#L880-L895)
with M4 equal to TT. Its two false exits remain open. M5 at line 885
lacks an independent counter. M6 at line 890 has both outcomes in the
validation-off pair. The checked `daemon-1-nx` entered M2 instead.
The daemon matcher has no false return in these four profiles. The
adapter profiles leave the async caller unentered. The seven proposals
above are six compound condition pairs and one singleton pair. None has
independent approval or release coverage credit. Recheck the mappings
after source, toolchain, optimization or feature changes.

## Reproduction

Use the producer revision and a new work directory. The live replay needs
Linux user and network namespaces, dnspython 2.9.2 and cryptography 51.0.1.
The optional decision run also needs the pinned nightly and its LLVM tools.
Keep the raw profiles and build logs outside Git.

```sh
python3 -B tools/reference/native_stock_build.py "$work/stock" --target "$work/target"
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_minimized_cache.py "$work/stock" "$work/report.json.gz"
unshare -Urn python3 -B tools/decision-coverage/s05_minimized.py "$work/decision" --stock "$work/stock"
python3 -B tools/decision-coverage/s05_minimized.py "$work/decision"
```

The [archived tests](../../../tools/reference/test_minimized_cache.py)
check the reduced reports without a network or signing environment.

```sh
python3 -B tools/reference/check_resolver_negative_proof_reference.py
PYTHONPATH=tools/reference python3 -B -m unittest test_minimized_cache test_iterative_nxdomain
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_negative_minimized_001
```
