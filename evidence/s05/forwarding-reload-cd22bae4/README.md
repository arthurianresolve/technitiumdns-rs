# Forwarding reload lifecycle and loopback diagnostic

This evidence extends `S05-MULTI-CAP` / Q033 after the forwarding index
comparison. Runtime implementation is `cd22bae4`; the diagnostic harness
follow-up commits are `7416d1fa` and `8b2af572`. Baseline release source is
`c0705fbae0ef175051bf6c3e2c89d8d52f1c840e`. The tested source, toolchain,
lockfile and binary identities are recorded in
[`build-environment-harness-fix-2.json`](build-environment-harness-fix-2.json).

The environment record lists 39 changed paths by count and retains a
digest of the path list. The candidate binary digest matches the [clean dispatcher build](../../s15/warm-cache-reload-requalification-6c835171/build-environment.json).
That match identifies the executable but cannot reconstruct the harness
checkout. Keep the timings as shared-host diagnostics.

## Runtime regressions

[`forwarding_reload.rs`](../../../crates/tdnsd/tests/forwarding_reload.rs)
adds four real-daemon tests using synthetic loopback peers:

- `s05_multi_cap_001_reloads_overlapping_large_rule_group_under_traffic`
  serves four query workers while replacing 1,000 filler rules and overlapping
  catch-all, wildcard and exact routes. It checks peer attribution, cache
  behavior across generations, unchanged-content reuse, malformed and
  oversized update rejection, and disabled/re-enabled forwarding.
- `s05_multi_cap_002_in_flight_query_keeps_its_published_route` holds an
  upstream reply until after generation 2 is published. The admitted query
  completes on its original route; a subsequent query uses the new route.
- `s05_multi_cap_003_dot_route_is_rebuilt_and_published_with_new_generation`
  starts on a certificate-authenticated DoT peer, publishes a UDP route, and
  verifies the new query reaches the UDP peer while the retired DoT peer count
  stays fixed. The self-signed certificate and trust file are synthetic.
- `s05_multi_cap_004_reload_can_create_the_first_forwarder` starts with
  forwarding disabled and no resolver peer, checks the initial refusal, then
  publishes the first forwarding generation and verifies the new peer answers.

The focused command passed all four tests after the DoT and first-peer
regressions were added:

```sh
cargo +1.99.1 test --locked -p tdnsd --test forwarding_reload -- --nocapture
```

The current forwarding-reload regressions also exercise encrypted route
replacement over DoH/2 and DoQ. Each starts a certificate-authenticated peer,
checks that the exact route reaches it, atomically publishes a generation that
routes the same name to UDP, then verifies that the next query reaches only the
new peer. These are candidate lifecycle checks; they do not compare encrypted
reload behavior with the pinned original. The current-source replay and test
output are recorded in
[the current-source test record](../forwarding-reload-current/README.md).

## Shared-host performance diagnostic

[`raw-v3.json`](raw-v3.json) retains all 38,448 successful query timings,
answers, peer counts, per-process RSS samples and 12 config publication
latencies. The Python harness used the same 1,000 filler rules, two synthetic
UDP peers and four clients in every trial. Each trial ran for eight seconds
with a scheduled 100 queries/second per client. Four trials each ran the
baseline, candidate steady state and candidate while publishing three changed
configurations. Trial order is retained in the raw report. The initial config
has 1,002 rules; the exact-rule variant has 1,003.

| Workload | Replies | P50 | P95 | P99 | Max observed RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline steady | 12,816 | 263.6 µs | 995.2 µs | 2.80 ms | 10,216 KiB |
| Candidate steady | 12,816 | 311.2 µs | 873.5 µs | 1.27 ms | 10,232 KiB |
| Candidate with reloads | 12,816 | 294.9 µs | 869.0 µs | 1.49 ms | 11,788 KiB |

The table pools samples and uses linearly interpolated percentiles; it is
descriptive. Per-trial percentiles and raw samples remain in the JSON. The 12
successful publications took 1.66–2.57 ms.
Each reload trial returned 3,204 valid answers. The initial query and cold
misses under the selected generations produced exactly two requests at each
peer; later queries were served from the matching generation's cache. No query
errors or unexpected answers occurred.

This shared-host loopback run does not have a predeclared performance margin,
dedicated CPU allocation or external traffic observer. The latency distributions
vary by trial, so they do not establish a speedup or a general non-regression
claim. The measured RSS increase during replacement is descriptive, not a
memory budget qualification. This diagnostic is not Q042 target-host evidence.

## Remaining Q033 work

The reload lifecycle is implemented and functionally exercised for
nonvalidating UDP routes, certificate-authenticated DoT, DoH/2 and DoQ to UDP
route changes, plus publication of an initial resolver from a no-resolver
process. The current-source tests are candidate lifecycle observations; they do
not compare encrypted reload behavior with the pinned original. The broader
forwarding-index replay remains the independent pinned-original evidence for
selector behavior. DNSSEC-validating routes, live authority and native
forwarding-zone integration, matched-load qualification, compiled MC/DC and
independent review remain open.
`Prepared::load` explicitly rejects named forwarders with
`dnssecValidation=true` because the explicit-forwarding adapter does not
currently perform that validation. This is a declared capability gap, not a
measured zero or a validation pass.

The legacy explicit-forwarding configuration is currently a separate daemon
mode from the native resolver and authority configuration. Startup argument
validation rejects combining `--forwarding-config` with either
`--resolver-config` or `--authority-config`/`--authority-state`; the regression
`native_resolver_and_authority_modes_reject_legacy_forwarding_config` pins
both combinations. Forwarding reload therefore does not publish routes into a
native authority/resolver generation. No matched pinned-original workflow
establishes this Rust CLI-specific combination as a compatibility behavior.
Track it as unfinished native forwarding/authority integration, not as an
approved compatibility decision. The candidate guard remains useful until
that integration is designed and reviewed.

The first two diagnostic launches stopped during daemon readiness observation
before collecting a trial. Their environment records are retained as
`build-environment.json` and `build-environment-harness-fix.json` and provide
no measurement credit. `raw-v3.json` is the complete successful campaign.
