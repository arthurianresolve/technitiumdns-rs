# S03 current default-feature Linux daemon

The [map](map.json) binds the optimized instrumented daemon to commit
`b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`. The [ledger](ledger.json)
reconstructs pairs from this build alone. The older [release review](../RELEASE-SOURCE-CLASSIFICATION.md)
is retained for its original binary. No old profile or pair receives credit
in this ledger.

The collector relocated all 185 original sites by unchanged source lines
and added 19 locations in the DoQ transport, resolver and CLI. Each
`site.instance` refers to a zero-based site and the symbol and branch index
under its `occurrences`. The 489 LLVM file records reconcile to 390 compiled
branches and 99 named folded records. Every residual must have the same span,
zero counts, a named unused symbol and a matching LLVM `Folded - Ignored`
annotation. Folded records receive no credit.

| Primary scope | Paired | Open |
| --- | ---: | ---: |
| Recursion | 20 | 4 |
| UDP | 24 | 13 |
| UDP destination | 10 | 2 |
| Egress | 58 | 73 |
| Early data and admission | 125 | 37 |
| TLS policy | 20 | 4 |
| Total | 257 | 133 |

Of 257 candidate pairs, 248 use the unique-cause-compatible rule and nine
use masking. Independent review is pending. [Source-only obligations](../SOURCE-ONLY-OBLIGATIONS.md)
and unselected conditions remain outside these counts. The release
denominator and percentage remain unset.

The [counter inventory](counters.json) checks the selected symbols in all
710 raw profiles with `llvm-profdata show --all-functions`. It compares
the symbol, control-flow hash, counter count and record multiplicity across
profiles, then checks the sum of function entries against each recorded
slot. Of 140 symbols, 100 have one record, 13 have two and two have three.
The other 25 have no matching raw record in any trial. Their 54 slots
(51 egress, two TLS policy and one UDP) have `per_trial: null`. A mapped
branch alone cannot establish a measured zero or a folded record.

Of the 79 other open slots, 40 lack true, 24 lack false, ten lack an
independence or invocation proof and five were never evaluated inside
functions that ran. For example, an empty DoQ slot has no connection
whose close reason could be held fixed. The ledger records the separately
measured live-versus-closed second checkout. For each measured open slot,
`per_trial` sums one run of every case after both runs agree on every
case's counts. Slots `4.0` through `7.0` are referral checks in the
dispatcher using [`Unconfigured`](../../../crates/tdnsd/src/dns.rs#L366). Its lookup returns
`None` and the [default route](../../../crates/tdns-engine/src/lib.rs#L27)
selects `Miss`. Native referral tests exercise a different compiled copy.
These observations do not exclude any slot.

## Evidence and controls

Each of 355 cases ran twice with one fresh process and one isolated
profile per trial. Each also ran twice on the packaged Rust 1.99.1
daemon. The verifier compares application results in [ordinary.json](ordinary.json)
and [faults.json](faults.json) against the corresponding instrumented runs
and each suite's independent expectations. These checks do not establish
parity with the original server. An initial packaged DoQ control used the
wrong certificate profile and returned SERVFAIL before any handshake.
The replay now uses the upstream suite's end-entity certificate setup.
Only the complete reruns contribute to these results.

[Matrix](matrix.json), [streams](streams.json),
[admission](admission.json), [upstreams](upstreams.json) and
[listeners](listeners.json) reuse the historical synthetic stimuli.
Their `inputs` entries retain the original coordinate map as the stable
site numbering input. The separate `map_sha256` always selects the new map.
The [call-site check](destination.json) requires one bind and one receive
initialization for each of the concrete and wildcard cases in both trials.
The [supplement](extra.json) varies recursion, source validation and DoQ CLI
options. [DoQ](doq.json) exercises fresh and pooled connections, prefix and
length checks, nonzero IDs, reset, reuse and reconnection. [View replay](doq-views.json)
independently matched seven original client replies per run in four runs.
The enabled policy used two connections, one per view, and the disabled
policy used five. These four runs provide functional evidence only.

The [UDP section trials](sections.json) vary one local peer reply per
daemon. Adding 32 NS records causes a single authority-count mismatch
on the bounded encoding and skips the additional-count check. Both inputs
have zero additional records. With a 512-byte EDNS limit and 32 A records,
adding one extended DNS error (EDE) triggers a retry without the diagnostic.
The answer still exceeds the limit. In the separate control with one A
record and 480 bytes of diagnostic text, the retry retains the complete A
record and sets TC. The verifier checks the exact client packets, peer
request count and invocation counts for slots `149.0` and `154.0`. The
cloned EDNS option at `155.0` has only a true outcome.

The [pressure trials](pressure.json) repeated the [DoQ qualification](../DOQ-CACHE-RELEASE.md)
stimuli on this ledger’s daemon. A single insert caused no eviction. Of
17 distinct views, only the seventeenth evicted an unexpired slot. The
60.2-second expiry control caused no eviction. With two callers waiting
for stream credit, the fresh caller received SERVFAIL and only the reused
caller’s question reached the replacement connection. The [single fresh
caller](cold.json) independently exercised the false retry guard. Closure
after a write skipped that guard. These observations identify the specific
invocations credited to slots `193.0` and `194.0` in both trials.

The [verifier](../../../tools/reference/verify_current_transport.py) rejects
stale runtime inputs, unknown slots, profile reuse, missing cases, altered
peer results, inconsistent function counts, reassigned source identifiers
and duplicate credits. The archived release checks run separately.

### Additional boundary cases

* The [74 socket cases](faults.json) isolate 47 more pairs. Across eight
  TCP listener instances, the controls vary accepted-socket address lookup,
  TCP_NODELAY, temporary versus fatal accept errors, and task completion
  between a denial and its retry. The release case frees the first client
  during a delayed accept. The verifier identifies the first completion
  poll separately from the terminal empty poll. A second peer with no
  active requests probes global capacity with 127 or 128 requests held.
* Linux `strace` injects results only into the isolated daemon. D04 compares
  a successful UDP send with a synthetic one-byte result. D10 compares
  EIO with EAGAIN. The latter takes the retry path, with no second send
  during observation. These are simulated syscall results. D07 remains
  open because a wildcard bind still receives a concrete destination.
  The other open destination slot, `106.0`, lacks a fixed IPv6 operand
  on the IPv4 path.
* The [16 QUIC cases](credit.json) isolate eight pairs across native and
  configured listeners. They vary HTTP/3 setup credit and request
  completeness, then stall HTTP/3 and DoQ replies with a zero stream
  window. Empty HTTP/3 DATA skips the chunk predicate at site 34.
* The [ten lease cases](leases.json) isolate six pairs across DoT and
  HTTP/2. They check the first ten-second idle deadline with and without
  renewal, eviction on the seventeenth view and the ninth successful
  answer crossing a connection age of sixty seconds.
* The [12 edge cases](edges.json) isolate two HTTP/2 admission pairs.
  After one reset, stream 31 receives a DNS answer with 15 earlier
  requests. With 16 earlier tasks, stream 33 receives REFUSED_STREAM.
  A QR=1 UDP packet skips reply length, a stale DoT entry skips the
  socket read, and absent and negotiated DoT ALPN both pass. These
  controls add no independence credit.

## Capture and replay

Use Linux with unprivileged user and network namespaces, OpenSSL, iproute2, strace 6.13,
the pinned nightly with llvm-tools, and a capture-only Python environment
with aioquic 1.3.0 and h2 4.3.0. No optional peer package is needed by the
offline verifier. From the repository root, use a fresh working directory.

```sh
set -eu
mkdir -p .reference
work=$(mktemp -d "$PWD/.reference/s03-current.XXXXXX")
tools=tools/decision-coverage
CARGO_TARGET_DIR="$work/target" LLVM_PROFILE_FILE="$work/build-%p.profraw" \
    RUSTFLAGS="-C instrument-coverage -Z coverage-options=condition" \
    cargo +nightly-2026-11-09 build --release --locked --offline -p tdnsd
binary="$work/target/release/tdnsd"
python3 -B "$tools/s03_remap.py" "$binary" "$work" map
for group in matrix streams admission upstreams listeners
do
    unshare -Urn python3 -B "$tools/s03_recapture.py" "$group" "$binary" "$work/$group"
done
python3 -B "$tools/s03_remap.py" "$binary" "$work" all
python3 -B "$tools/s03_current_destination.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_supplement.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_udp_sections.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_doq_cases.py" "$binary" "$work"
# Build package-a using the S01 packaging steps in the revalidation report.
peer="$PWD/.reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn python3 -B "$tools/s03_doq_pressure.py" "$binary" "$peer" "$work"
unshare -Urn python3 -B "$tools/s03_doq_cold.py" "$binary" "$work"
LLVM_PROFILE_FILE="$work/view-%p.profraw" \
    unshare -Urn python3 -B tools/reference/replay_doq_views.py "$binary" > "$work/doq-views.json"
python3 -B "$tools/s03_supplement.py" "$binary" "$work" --replay
python3 -B "$tools/s03_udp_sections.py" "$binary" "$work" --replay
python3 -B "$tools/s03_doq_cases.py" "$binary" "$work" --replay
python3 -B "$tools/s03_doq_pressure.py" "$binary" "$peer" "$work" --replay
python3 -B "$tools/s03_doq_cold.py" "$binary" "$work" --replay
unshare -Urn python3 -B "$tools/s03_socket_faults.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_socket_faults.py" "$binary" "$peer" "$work" --replay
for suite in credit edges
do
    unshare -Urn python3 -B "$tools/s03_$suite.py" "$binary" "$work"
    python3 -B "$tools/s03_$suite.py" "$binary" "$work" --replay
done
for proto in tls https
do
    for kind in idle renew full evict age
    do
        unshare -Urn python3 -B "$tools/s03_leases.py" "$binary" "$work" "$proto/$kind"
        python3 -B "$tools/s03_leases.py" "$binary" "$work" "$proto/$kind" --replay
    done
done
python3 -B "$tools/s03_counter_inventory.py" "$binary" "$work"
python3 -B "$tools/s03_counter_inventory.py" "$binary" "$work" --replay
for group in leases pressure credit matrix streams admission upstreams listeners sections cold doq extra edges
do
    unshare -Urn python3 -B "$tools/s03_ordinary.py" "$peer" "$work" "$group"
done
python3 -B "$tools/s03_ordinary.py" "$peer" "$work" assemble
python3 -B tools/reference/verify_current_transport.py
```

The last command checks the committed reports. For raw replay of the five
main groups, save their JSON files, rerun `s03_remap.py` with `all` and
compare each output byte for byte with its saved copy. New builds and
fresh certificates can change identities. Review those changes separately
from application results, source coordinates and condition vectors.
