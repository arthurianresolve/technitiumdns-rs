# Forwarding-index compatibility comparison

`S05-FORWARD-001`, Q033. The [packet-free report](report.json) qualifies the
recorded selector and physical UDP comparison. Independent compatibility
review and broader S05/S06 acceptance remain open.

| Layer | Repeated observations | Result |
| --- | --- | --- |
| Imported policy descriptors | 480 original observations per pass across five fixtures; two passes each through the current index and exact prior scanner | Rule, target transport, endpoint, validation flag, network/view and local-authority checks match. |
| Physical daemon | 769 exchanges per run: setup plus 16 configurations × 24 view/question profiles × cold/warm; two original and six Rust runs | Client reply bytes, actual peer sockets, distinct view answers and cold/warm work match. |
| Route observer | Two of the six Rust runs use the index observer | Live selected network, group, rule and target fields match original descriptors; stock controls emit no observer events. |

Fourteen original cache callbacks per pass are retained separately with their
actual identities and query digests. Native internal-callback observations are
unmeasured (`null`), not measured zeroes. The daemon layer uses **UDP and
nonvalidating targets**. The descriptor layer retains mixed transport and
validation fields; it provides no TLS or DNSSEC execution credit.

Producer `b34d9a0c` freezes the inputs, workers, overlays and build records.
Verification at `decd26ab` separately binds the corrected comparator and raw
auditor. Original common-input controls and two fresh original captures precede
candidate collection. All 24 worker processes have separate identities and
loopback-only network namespaces; six Rust matrix workers start 102 distinct
daemons. The old scanner runs inside the current daemon. Its selection and
matching functions are byte-identical to `17e82a97^`; this is an algorithm
control, with no claim about every behavior of that historical daemon.

Builds clean repository path packages while retaining external dependency
caches. The unmodified index executable matches the qualified stock daemon;
index, prior-scan and observer executables have distinct hashes. Raw audits
check their retained binaries, exact private overlays, compiler streams,
project inputs, configurations, selector inputs and observer logs. The report
binds the frozen capture producer and later verification source independently.
It contains synthetic typed observations and digests, with no packets or
private paths. The implementation agent performed these audits; independent
approval remains pending.

[Inputs](inputs.json) ·
[Case and overlays](../../../tools/reference/forwarding_index_case.py) ·
[Build and capture](../../../tools/reference/capture_forwarding_index.py) ·
[Comparator](../../../tools/reference/compare_forwarding_index.py) ·
[Raw auditor](../../../tools/reference/forwarding_index_evidence.py) ·
[Default verifier](../../../tools/reference/verify_forwarding_index.py) ·
[Harness controls](../../../tools/reference/test_forwarding_index_case.py) ·
[Report controls](../../../tools/reference/test_forwarding_index_evidence.py)

```sh
python3 tools/reference/verify_forwarding_index.py
PYTHONPATH=tools/reference python3 -m unittest test_forwarding_index_case test_forwarding_index_evidence
python3 tools/reference/verify_forwarding_index.py --work RETAINED_CAPTURE
```

The report controls reject changed source/stock/overlay identities, borrowed
processes, missing observations, altered upstream DO, rehashed wrong outcomes
and invented performance, structural-coverage or approval credit. Default
qualification requires the current runtime and exact verification sources.
Explicit historical validation supplies no current-runtime qualification.
The main evidence gate checks this report before retaining its broader
integrated-forwarder freshness rejection at `68700e9`. Reload races, policy
reload cost, representative load, daemon latency/memory, other routing and
lifecycle schedules, measured coverage and independent acceptance remain open.

## Forwarding reload lifecycle update

Verification at `ca4957ea` rejected the older report for runtime drift.
The [new comparison](../forwarding-index-1ae0e49c/README.md) passed the
source check and raw audit for ten candidate runs. Reload under traffic
remains unmeasured.

At `ca4957ea`, `tdnsd` called
[`forwarding::Prepared::load`](../../../crates/tdnsd/src/main.rs) once while
assembling the startup configuration. The resulting
[`ForwardingPolicy`](../../../crates/tdns-policy/src/forwarding.rs) owns its
validated rules and indexes for that process lifetime. The runtime has no
forwarding-config watcher, management operation or signal handler that rebuilds
and publishes this policy. The daemon's SIGHUP loop is in
[`authority::load`](../../../crates/tdnsd/src/authority.rs) and reloads the
authority snapshot; it does not reload forwarding policy.

The follow-up at [`cd22bae4`](../forwarding-reload-cd22bae4/README.md)
implements SIGHUP forwarding reload with bounded input reads, validation
before publication, generation-scoped resolver cache namespaces and immutable
dispatcher snapshots. Two daemon regressions cover overlapping 1,000-rule
replacement under traffic and an in-flight query that spans publication.
Invalid and oversized updates leave the last published route live.

The follow-up's four real-daemon regressions cover UDP replacement, in-flight
snapshot retention, first-peer creation and an authenticated DoT-to-UDP route change. Its 12-trial
shared-host diagnostic compares baseline steady,
candidate steady and candidate reload traffic, retaining 38,448 valid replies,
RSS samples and all publication timings. It is descriptive only: the workload
is loopback and no margin was declared. pinned-original DoH/2 and DoQ reload comparison, validating
routes, live authority/forwarder-zone integration, target-load qualification,
MC/DC and independent review remain open. Fresh-daemon original comparisons
still establish the prior UDP selector scope; this implementation change does
not replace that pinned-original evidence or close S05 acceptance.

## Retained failed attempts and corrections

The first expanded original runs stopped at client ID `44301`. Focused
reproduction identified a separate internal callback, ID 0 at `0.0.0.0:0`,
rather than a mutated physical-client ID. The corrected observer snapshots
headers, questions and endpoints and validates internal A cache probes and
NS suffix callbacks separately. Physical-client correlation stays mandatory.

Original selector captures show that an uppercase configured rule falls
through to the catch-all for a lowercase question. The fixture retains that
observation and adds a lowercase positive control; expected values do not
come from Rust output.

After corrected original collection, the shared nonroot encoder rejected the
valid root question `44025`. A decoder-based comparison and malformed-root
regressions correct that harness defect; the
[pre-correction checkpoint](https://github.com/arthurianresolve/technitiumdns-rs/blob/253eb3df7d0f6a585db665cbb17b9582d04d1970/evidence/s05/forwarding-index-current/README.md)
retains the failing observation. Candidate checks also exposed a
borrowed native-resolver DO=1 assumption; this explicit-peer workload instead
matches the original's DO=0 on all 385 peer requests per pass. A DO mutation
must fail. The unrelated native-resolver DO deviation remains separately
tracked.

The first frozen-worker launch rejected the build checkout's untracked probe
source before starting candidates. A separate clean checkout of the exact
producer passed the unchanged guard. All failed drivers, manifests, captures,
diagnostic observations and earlier report versions remain retained privately.
