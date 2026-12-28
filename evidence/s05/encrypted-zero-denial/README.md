# Signed scoped denial over DoT and DoH/2

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
192 stock and observer processes.
Across 576 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../SIGNED-ROUTES-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This matrix extends the [signed UDP workload](../signed-zero-denial/README.md)
to default, conditional and named native forwarders over DoT and DoH/2.
All 288 original/stock/observer processes pass the declared response and
cache checks. Compatibility decisions and integrated S05/S06 acceptance
remain pending independent review.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_encrypted_zero_denial.py) ·
[Verifier](../../../tools/reference/verify_encrypted_zero_denial.py)

## Coverage and route controls

Each position has 32 processes per executable: both transports, both ECS
families, validation off/on, NXDOMAIN/NODATA and two repetitions. The
five-step workload primes broad and disjoint answers, expires the broad
entry, supplies a signed TTL-zero denial, refetches covered data and reads
the disjoint entry warm. A separate DNSKEY warm-up precedes those steps.
Client and upstream sockets use IPv4; IPv6 here identifies the ECS option.

| Position | Pinned original | Rust |
| --- | --- | --- |
| Default | Server default forwarder | View default, backend 0 |
| Conditional | Authoritative forwarder zone | Conditional rule, backend 1 |
| Named native | Same original forwarder-zone primitive | Authoritative forwarding zone selects `blue`, backend 2 |

The named Rust configuration also has a competing conditional rule pointing
to the fallback peer. Before the workload, TTL-zero positive controls prove
that the default fallback and that rule work on backends 0 and 1. The
workload then selects backend 2 and sends no additional fallback query.
Conditional profiles have the default fallback control. These controls
are Rust readiness checks, separate from the matched original workload.

The records contain 1,728 workload replies, 288 local-authority controls,
192 route-control replies, 576 original direct-cache observations and 672
native snapshots. The native total includes 576 workload snapshots and 96
control publications with zero retained entries or bytes.

| Records | Original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named native | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

## Results

Both implementations return the expected positive answers and denial
RCODE, refetch the covered answer and retain the live disjoint answer.
Rust preserves TTL zero and the caller's ECS prefix and removes the
overlapping broad response-cache entry. The original returns denial TTL 30,
echoes the capped prefix on cold/refreshed replies, and retains expired
broad and negative records. Its snapshots explicitly report those records
as expired and stale. Matching positive TTLs agree exactly in this capture.

With validation enabled, both set AD and return independently verified
signatures. With validation disabled, the original clears response DO and
omits signatures/NSEC; Rust preserves client DO and the supplied proofs.
The original global validation setting follows its selected forwarder in
this matrix. Rust's independent readiness-control targets stay nonvalidating.
The [older conditional observations](../do-signature/README.md) instead kept
original global validation enabled while disabling the selected forwarder;
those replies retained DO. Keep these configurations distinct.

Every nonvalidating process makes five workload peer requests. Validating
processes make 12 original versus 27 Rust requests. Across the 96 compared
profiles, this is 816 original versus 1,536 Rust requests. The comparison
retains 384 ECS differences, 288 DO differences, 240 positive signature
visibility differences, 96 denial-authority differences and 288 cumulative
peer-count differences.

Every original process uses one successful TLS session for its workload;
Rust uses three, serving the DNSKEY warm-up and the two scoped contexts.
Session request counts are 5 on the nonvalidating original versus 1/3/1
on Rust; with validation they are 12 versus 7/12/8. Readiness-control
sessions are recorded separately. These are functional connection and
request counts; load, latency and connection-lifetime qualification remain
open.

The native observations concern the project-owned response pool. Internal
Hickory validation and name-server caches are outside these snapshots.
The [CD/checked route matrix](../checked-ecs-routes/README.md) now covers those
transitions at all 12 supported route positions. Other source/view combinations,
IPv6 upstream sockets, protocol failure races and production load remain separate checks.

## Provenance and verification

The original campaign at `b5067f5d` bound the independent parent workload, the
loaded reference assemblies, runner, native runtime trees, lockfile,
fixture-root builds and executable identities. The original uses .NET SDK
10.0.405 and records actual runtime 10.0.16 in every process. Rust uses the
locked 1.99.1 builds with unchanged runtime source. Python 3.13.5,
dnspython 2.9.2, cryptography 51.0.1, h2 4.3.0 and OpenSSL 3.5.10 are recorded.

Each process generates a fresh synthetic signing chain and TLS certificate.
Both the chain and returned signatures are independently checked. The
per-process synthetic CA is supplied through `SSL_CERT_FILE` and
`SSL_CERT_DIR`; host trust configuration is unchanged. Successful sessions
record TLS 1.3, actual ALPN and source, with every DNS exchange bound to its
session. This does not establish acceptance against the deployment trust
store.

The first DoT pilot rejected an absent ALPN before a valid DNS exchange.
Its failing logs remain local, but the rejected handshake's actual ALPN
was not preserved. The corrected observer records the negotiated value,
permits absent ALPN for DoT and requires `h2` for DoH/2. The complete repeats
above pass with absent DoT ALPN and `h2` for DoH/2. The initial attempt
receives no compatibility credit.

```sh
python3 -B tools/reference/verify_encrypted_zero_denial.py
python3 -B -m unittest discover -s tools/reference -p test_encrypted_zero_denial.py
```

The optional verifier argument `--raw-root "$capture_parent"` checks all
retained client/peer byte bindings, successful TLS sessions, route controls,
cache snapshots and original compiled source copies. That audit passes for
all 288 processes. [Rejection controls](../../../tools/reference/test_encrypted_zero_denial.py)
cover missing repetitions, reused processes, wrong source/build identity,
TLS/ALPN, exchange attribution, default/rule controls, selected routes and
typed zero measurements. Raw packets, generated keys, certificates, logs,
anchors and configuration remain outside Git.
