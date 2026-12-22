# SOA and EDE admission cache state at `92a7f45`

Cases `S05-STALE-001` and `S05-POS-EDE-ADMISSION` under Q027. Two stock and
two instrumented daemon processes per suite replayed the frozen
[negative admission inputs](resolver-negative-malformed-inputs.json) and
[positive EDE inputs](resolver-positive-ede-inputs.json). All eight processes
ran in separate loopback-only namespaces, using the existing source-bound
replayers and independently captured Technitium peer packets.

The [observation record](resolver-admission-cache-92a7f45.json) binds the
runtime tree, replay tools, executable hashes and process identities to
`92a7f4571fc7ccbba488020fbf5a7ea8031b3f70`. Stock and instrumented executables
were built with Rust 1.99.1, locked and offline. All 48 typed client replies
and their peer-work observations matched across both stock and both observer
runs of each suite.

| Frozen scenario | Direct cache observation in both instrumented processes |
| --- | --- |
| Covering-SOA NXDOMAIN | One fresh negative entry, TTL 20, no diagnostics; the warm reply selects that same cached answer |
| Unrelated-SOA NXDOMAIN | No answer entry; an `Upstream` failure entry has ten seconds remaining at publication and the subsequent failure-cache hit |
| Covering SOA with one-byte EDE | One fresh negative entry, TTL 20, no diagnostic payload; the warm reply selects that same cached answer |
| Baseline positive A | One fresh positive entry, TTL 30, no diagnostics; the warm reply selects that same cached answer |
| Valid EDE with positive A | One fresh positive entry, TTL 30; retained EDE payload `0000` matches the pinned packet; the warm reply selects the same answer and omits the supplemental diagnostic on the wire |
| One-byte EDE with positive A | One fresh positive entry, TTL 30, no diagnostic payload; the warm reply selects that same cached answer |

The observer recorded 24 publication/read snapshots. All had zero active
flights and no ECS scope indexes. Query keys retained the expected route,
generation, validation and signature-request state. Answer-cache accounting
equalled the sum of retained entry charges and stayed unchanged between each
publication and its subsequent read. The negative suite retained two answer
entries and one failure entry after all three scenarios; the positive suite
retained three answer entries and no failure entries. These are cache
reservation measurements, not process RSS or failure-cache byte accounting.

Stock executable SHA-256:
`377f52082c5c0ec9f745515921310255543fbc8dd79963bd030d77458cb4ca59`.
Instrumented executable SHA-256:
`7c96aa396ec939d2ec3fb263d694ce17830d249d4f1de09f50596a53a9c8b837`.
The [disposable probe](../../tools/reference/admission_cache_observer.rs)
reads cache state and `Answer.errors`; pointer identity links each warm hit
to the retained answer. The overlay is absent from the production daemon.

The [capture and verifier](../../tools/reference/observe_admission_cache.py)
reject ten controls: missing snapshots, retained malformed diagnostics,
changed negative TTL, admitted unrelated SOA, missing failure backoff,
incorrect selected answer, changed byte accounting, an extra flight, reused
process identity and substitution of the stock executable for the observer.
The focused checker suite also rejects wrong route generations, expired
failure entries and moved or duplicated instrumentation sites.

The focused observer suite passed three tests. The full offline evidence
verifier passed with 352 comparator tests, including the eight-daemon record
and all ten mutation controls. Updated evidence-document links also resolve.

```sh
CARGO_BUILD_JOBS=2 python3 -B tools/reference/observe_admission_cache.py --capture
python3 -B tools/reference/observe_admission_cache.py --verify evidence/s05/resolver-admission-cache-92a7f45.json
python3 -B -m unittest discover -s tools/reference -p test_observe_admission_cache.py
python3 -Bu tools/reference/verify_evidence.py
```

Measured binaries and build logs remain under ignored
`.reference/admission-cache/capture.6fw8dkw3/`; raw client/peer packets and
daemon stderr remain under the replayers' ignored native run directories.
Successful capture removes its disposable compilation products while
preserving the measured executable copies and observations.

This covers direct Rust daemon cache state for the six unscoped,
nonvalidating native UDP schedules. Stale transitions, ECS, validating and
encrypted routes retain separate evidence requirements. The pinned original
still caches the unrelated SOA and returns SERVFAIL after the one-byte EDE,
where Rust rejects the unrelated SOA and preserves otherwise valid answers.
Independent adjudication of those intentional differences, broader Q027
coverage and S05 acceptance remain open.
