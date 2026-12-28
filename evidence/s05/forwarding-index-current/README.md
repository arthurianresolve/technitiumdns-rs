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

## Forwarding reload lifecycle gap

Current-source verification was rerun at `ca4957ea` with
`python3 tools/reference/verify_forwarding_index.py`. It failed because the
retained report's runtime-source object map differs from the committed current
source. The prior descriptor and physical UDP results remain historical
observations; they do not earn current-source qualification until the
forwarding-index comparison is regenerated and independently verified at the
current runtime.

At current runtime `ca4957ea`, `tdnsd` calls
[`forwarding::Prepared::load`](../../../crates/tdnsd/src/main.rs) once while
assembling the startup configuration. The resulting
[`ForwardingPolicy`](../../../crates/tdns-policy/src/forwarding.rs) owns its
validated rules and indexes for that process lifetime. The runtime has no
forwarding-config watcher, management operation or signal handler that rebuilds
and publishes this policy. The daemon's SIGHUP loop is in
[`authority::load`](../../../crates/tdnsd/src/authority.rs) and reloads the
authority snapshot; it does not reload forwarding policy.

Therefore `S05-MULTI-CAP`'s requested overlapping-rule reload under traffic is
not supported by the current runtime. Fresh-daemon trials establish route
selection behavior but do not measure reload races, peak reload memory or
query latency during publication. These are implementation/lifecycle gaps,
not missing repetitions of the existing fresh-daemon UDP workload. Before
claiming closure, either establish and review a supported forwarding reload
lifecycle with regressions, or revise the recommendation's scope. Then
measure overlapping-rule publication under load and cover encrypted and
validating routes. Until then, keep MI-067 and S05 acceptance open.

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
