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
| UDP | 22 | 15 |
| UDP destination | 8 | 4 |
| Egress | 52 | 79 |
| Early data and admission | 72 | 90 |
| TLS policy | 20 | 4 |
| Total | 194 | 196 |

Of the 194 paired slots, 185 have unique-cause-compatible evidence and
nine have masking evidence. Among the open slots, 66 were never evaluated,
69 lack true, 55 lack false and six lack an independence or invocation
proof. For example, an empty DoQ connection slot has no connection whose
close reason could be held fixed. The ledger records this separately from
the measured live-versus-closed second checkout. [Source-only obligations](../SOURCE-ONLY-OBLIGATIONS.md)
and any unselected conditions remain outside these counts. The release
denominator and percentage remain unset. Independent review is pending.

The verifier compares all branch and function counts between trials for
each case, including unpaired slots. Each open row reports the sum across
one trial of all cases in `per_trial`. Of the 66 unevaluated slots, 54 had
no function entries. The other 12 were inside functions that ran. For
example, `4.0` through `7.0` are referral checks in the dispatcher using
[`Unconfigured`](../../../crates/tdnsd/src/dns.rs#L366). Its lookup returns
`None` and the [default route](../../../crates/tdns-engine/src/lib.rs#L27)
selects `Miss`. Native referral tests exercise a different compiled copy.
These observations do not exclude any slot.

## Evidence and controls

Each of 243 cases ran twice with one fresh process and one isolated
profile per trial. [Matrix](matrix.json), [streams](streams.json),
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

## Capture and replay

Use Linux with unprivileged user and network namespaces, OpenSSL, iproute2,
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
python3 -B tools/reference/verify_current_transport.py
```

The last command checks the committed reports. For raw replay of the five
main groups, save their JSON files, rerun `s03_remap.py` with `all` and
compare each output byte for byte with its saved copy. New builds and
fresh certificates can change identities. Review those changes separately
from application results, source coordinates and condition vectors.
