# Native FIN response-phase repair after merged-input requalification

At capture source `7547fce7fa8dc68dfe1f9c77dcc859c51cc8cc01`, four fresh
original processes completed and were frozen before eight fresh Rust processes
ran. Both TLS 1.2 and TLS 1.3, managed and unpooled native HTTPS forwarding, were
repeated independently. The [execution record](execution.json) preserves all
12 executions, inputs, normalized observation hashes and executable identities.
The retained [stock build](build.json) is from runtime-equivalent source
`1e94fd097d0bac4236dbdc8c83ff48eab01712ee`; this is not a new build claim.

All **84 client replies** compare with zero reply or diagnostic differences.
Every original and Rust run sends **four POSTs and one FIN**. All authorities
include `peer.lab.example.com:8854`. The upstream DO mismatch remains measured:
original false, Rust true. No other close/write boundary or transport parity is
inferred.

The preceding [candidate-only cohort](../native-doh-fin-1e94fd09/README.md)
retains its four reused originals. This new cohort was needed because incoming
`dev` changed `reviewed_evidence.py`, a shared capture input. Its twelve process
identities are distinct from every prior native FIN cohort. Nothing rewrites the
earlier omitted-port or five-POST observations.

The [integration qualification](../../material-improvements/doh-body-integration-7547fce7.json)
records 1,312 passing workspace tests, zero failures, 16 ignored and 101 result
groups. All 134 forwarding tests pass. Eleven obsolete FIN fixture expectations
first failed after the intended repair change; their corrected tests preserve
all route/session cases, failure suppression, cache, silence, TLS handshakes and
socket ownership. TCP FIN releases the failed owner; RST_STREAM keeps the old
unpooled owner until the later independent acquisition. Clippy, formatting and
local plan/API checks pass. The original guard regression and failed fixture
run remain identified by log digests.

The verifier retains all four cohorts and requires four POSTs, one FIN and the
correct origin for current publication. Fourteen native FIN tests and seventeen
origin/body publication tests pass, including reused-producer, complete-input,
runner, frozen-reference, distinct-process and reintroduced-replay controls.
Only normalized synthetic observations are committed; raw state, credentials,
keys, logs and binaries remain private.

```sh
python3 -B tools/reference/verify_native_doh_fin.py
python3 -B -m unittest discover -s tools/reference -p 'test_doh_*publication.py'
python3 -B -m unittest discover -s tools/reference -p test_compare_native_doh_fin.py
```

Conditional/named routes still lack paired original FIN captures. Other
close/write boundaries, HTTP/3 network comparison, matched load, structural
coverage and independent review remain open. No slice is accepted here.
