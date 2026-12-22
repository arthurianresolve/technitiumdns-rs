# S05 response-local DNSKEY reuse

Cases `S05-PQ-DNSSEC-001/002` under Q040 and Q044. Runtime change
`881e73b1e73a1f95d4bf2942db832c7f832ccaf2` and replay checkpoint
`48bbec43efb606c7927a1295417c72f0898d4ff9`.

The validator can reuse a DNSKEY answer across the SOA and denial RRsets
in a single response. Admission requires a complete NOERROR response with
authenticated DNSKEY records and an authenticated DNSKEY RRSIG for the
queried owner. Reuse is bounded by the smallest key and proving-signature
TTL measured from lookup start, the RRSIG inception and expiry, four
answers, and 16 KiB per answer. Each RRset is still verified independently.
The table is discarded with the response. A zero TTL on either the key
or its signature prevents reuse. Failed validation and pending lookups
are outside this table.

The focused synthetic denial checks perform two DNSKEY lookups with reuse
disabled by zero TTL and one with a live signed keyset. A subsequent
request starts fresh. The lifetime control checks unauthenticated keys
and signatures, wall-clock validity and the monotonic deadline. All 94
vendored Hickory net library tests passed on locked Rust 1.99.1.
[Adapter regressions](../../vendor/hickory-net/src/dnssec/handle_tests.rs)

## Independent BIND replay

The [four live BIND trials](pq-dnssec-bind-ksk-reuse-881e73b.json) used
ordinary and strict views on the same daemon, reversed priming order,
and hybrid DoT and HTTP/2 DoH. All 360 typed client replies matched the
[previous Rust replay](pq-dnssec-bind-ksk-views-921e83b.json), including
rcode, AD, EDE, reply sizes, signatures' roles and NSEC3 proof fields.
Each recording verifies the generated signatures against its own
authoritative controls. The cross-run comparison omits generated key tags
and signature digests. Both records have zero peer work on all 144 warm and
24 failure-backoff reads.

| Cold or fresh exchange | Child DNSKEY requests before | Child DNSKEY requests after | All peer requests before | All peer requests after |
| --- | ---: | ---: | ---: | ---: |
| Authenticated NXDOMAIN | 224 | 56 | 321 | 125 |
| Authenticated NODATA | 112 | 56 | 172 | 123 |
| Retired-signature NXDOMAIN | 32 | 32 | 71 | 70 |
| Retired-signature NODATA | 16 | 16 | 49 | 49 |

Each authenticated negative row covers 56 reads. All 64 cold or fresh A
reads used four queries each. The single-request total difference for
retired NXDOMAIN was a DS request. Repeat lookups and fallback work on
failed proofs remain open under Q040. These counts apply to the observed
schedule. Pinned-original upstream DNSKEY counts on comparable signed
denials, independent compatibility review and release MC/DC remain open.

```sh
python3 -B tools/reference/check_bind_ksk.py --bind-build "$BIND_SIGNING_BUILD" --encrypted-named "$BIND_DOH_NAMED" --nsec3 --mixed-views
python3 -B tools/reference/check_bind_ksk.py --verify evidence/s05/pq-dnssec-bind-ksk-reuse-881e73b.json
```

## Source-bound refresh

At `48bbec4`, the [42-workload algorithm record](pq-dnssec-algorithms-48bbec4.json)
retains the earlier typed client replies and TCP fallback results.
Each of the eight algorithm-18 and algorithm-19 denial workloads
used two fewer peer requests for both CD settings. The adjusted assertions
keep exact peer counts for the remaining workloads. The first run with
the old expectation observed ten peer requests instead of twelve on the
algorithm-18 NODATA CD-clear query. A disposable diagnostic held the
reply and peer-attribution assertions fixed and measured the full delta
before the exact regression was updated.

The [55-scenario advertised-PQ record](pq-dnssec-policy-48bbec4.json)
retains 1,042 aggregate cold peer requests and its previous typed
outcomes. Both suites ran twice under distinct test processes in isolated
loopback namespaces.

The [stale-referral cache observer](resolver-stale-referral-cache-48bbec4.json)
and [deadline recovery replay](resolver-stale-referral-recovery-48bbec4.json)
cover Q027 at the same source. Stock and instrumented daemon replies agree.
Both deadline orders replace the stale entry and clear active retry.

The original and Rust cold ECS echo difference, independent review and
integrated S05/S06 acceptance remain open. The unsigned zero-cap replay
retains its existing source binding for its tested paths.

The locked Rust 1.99.1 workspace suite passed 973 tests with 14 ignored. The
isolated PQ suites exercise their two cases separately.


## Standalone resolver replay

The historical candidate recordings include a second parent DNSKEY request on
the validated insecure-delegation path. The current UDP, DoT and DoH/2
expectations remove exactly that request. The checker applies the documented
reuse rule to the historical candidate inputs and retains every other request,
destination, flag and client outcome. The client replay continues to compare
all 39 replies with the pinned original. The S05-DNSKEY-REUSE review is pending.

[Candidate expectations](../../tools/reference/resolver_spike_expected.py)

For local verification, use a locked validation build of the standalone
probe. Substitute the current mode in the following command and run it twice
for each of `forwarded-validation` and `validation`. The launcher under
`tools/resolver-spike` belongs to the source-bound historical replay.

```sh
set -eu
mode=forwarded-validation
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
out=$(mktemp -d)
binary=${CARGO_TARGET_DIR:-tools/resolver-spike/target}/debug/tdns-resolver-spike
outer=$(readlink /proc/self/ns/net)
python3 -B tools/reference/resolver_spike_expected.py "$mode" > "$out/expected.json"
for pass in a b; do
  mkdir "$out/$pass"
  timeout 25 unshare -Urn sh -ec 'ip link set lo up; exec "$@"' sh \
    "$binary" "$outer" "--$mode" "$out/$pass" > "$out/$pass.json"
  diff -u "$out/expected.json" "$out/$pass.json"
done
```
