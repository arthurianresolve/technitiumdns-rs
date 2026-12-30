# Reference capture and offline verification

Run the checks from the repository root in a full Git clone. The comparison
phase reads submitted records using the Python standard library. The default
command then runs the checker tests in a fresh process. The lifetime snapshot
tests import signed fixture helpers that require dnspython and cryptography.

Prepare an isolated environment once, with access to the pinned packages
or a local wheel cache.

```sh
python3 -m venv .reference/verify-venv
.reference/verify-venv/bin/python -m pip install --only-binary=:all: -r tools/reference/requirements-verify.txt
```

Run the full offline checks with that interpreter.

```sh
.reference/verify-venv/bin/python -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py
```

To diagnose the two phases separately, run the following commands.

```sh
python3 -B tools/reference/verify_evidence.py --comparisons-only
.reference/verify-venv/bin/python -B -m unittest discover -s tools/reference
```

The [driver](verify_evidence.py) calls the sections in
[`evidence_checks/`](evidence_checks/) in their original comparison order and
stops on the first rejection. Each section exposes `verify()`; sections that
compare provenance across slices receive the previously checked identities
explicitly. Importing the driver does not replay evidence or start tests.
The final S05 freshness check still follows the independent authority and
transfer comparisons.

For example, replay the foundation section from the repository root with the
same verification interpreter:

```sh
PYTHONPATH=tools/reference .reference/verify-venv/bin/python -B -c 'from evidence_checks.foundation import verify; verify()'
```

An individual section passing does not qualify the other comparisons or the
full candidate. Run the aggregate command for the complete comparison phase.

Some [checker tests](runtime_test_fixture.py) use temporary detached worktrees
under `.reference/` so they can check a capture against its recorded sources.
Those tests can pass while the candidate still needs fresh measurements.
Use `verify_evidence.py` for current qualification and
`python3 -B tools/reference/evidence_freshness.py` to list changed campaign inputs.

[Verify](../../.github/workflows/verify.yml) runs runtime, evidence replay,
offline reference tests, packaging and DNSCrypt in separate jobs on pushes
to `dev` and pull requests. A stale report stops comparison replay while the
regression suite runs independently. The required `msrv` check waits for all
five jobs and fails if any fails or is skipped.
The cache holds Cargo registry downloads and pip downloads. Each build uses
locked dependencies and each capture rebuilds its repository packages.
The [resolver trial](../../.github/workflows/resolver-spike.yml)
separately builds and unit tests the locked Rust 1.99.1 default, encrypted
and validation profiles when its inputs or tooling change. It also runs
iterative validation, encrypted validation and signed stale replay twice
in isolated loopback namespaces. Original server captures and instrumented
coverage runs remain separate.

| Scope | Offline checks |
| --- | --- |
| S00 | Pinned 27-entry index including the [acceptance record](../../evidence/s00/review-2026-12-15/ACCEPTANCE.md), reproduction and frozen TTL answers. Check every digest and replay both captures. |
| S02 | Reviewed private-record and early-zone fixture digests and case counts. |
| S03 | Transport, egress, UDP boundaries and recorded recursion and glue decision summaries. Check membership, counts and file digests. |
| S04 | Policy, forwarding, CNAME, report and selector replay, recorded decision summaries and [HTTP activity windows](../../evidence/s04/CHECK-TIME.md). Per-feed internal clocks remain unverified. |
| S05 | Original reply records, [resolver admission capacity](../../evidence/s05/RESOLVER-ADMISSION.md), [cross-view admission](../../evidence/s05/RESOLVER-VIEW-ADMISSION.md), [caller timeout and TCP disconnect](../../evidence/s05/RESOLVER-SHARING.md), [UDP forwarding validation comparison](../../evidence/s05/RESOLVER-VALIDATION.md#matched-udp-forwarding-adapter-trial), DNSSEC verdicts per phase, worker, encrypted transport, [cancellation and same-client recovery](../../evidence/s05/RESOLVER-SPIKE.md#encrypted-caller-cancellation), [isolated source binding](../../evidence/s05/RESOLVER-SPIKE.md#resolver-source-binding-on-isolated-interfaces) and [iterative validation](../../evidence/s05/RESOLVER-SPIKE.md#iterative-dnssec-validation), signed and unsigned stale trials and concurrent forwarding views. |

## PQ DNSSEC daemon evidence

The ignored algorithm-14–19 and advertised-PQ policy daemon tests each emit a
run directory containing `run.json` and `summary.json`. After capturing two
fresh processes for each case at the same clean runtime commit, publish records
with `tools/reference/export_pq_dnssec_replays.py`, using the corresponding
`--policy-run-a` / `--policy-run-b` and `--algorithm-run-a` /
`--algorithm-run-b` directory options. By default, the exporter writes records
named for the measured commit under `evidence/s05/`. It checks identical typed
summaries, distinct processes, binary and lockfile identities, Rust 1.99.1,
loopback-only network state, runtime source and synthetic peer source. The
offline verifier checks the published digest and current source bindings; it
does not infer independent execution or review approval from a saved record.

The [integrity checks](reviewed_evidence.py) bind the S00 index and grouped
summaries (apart from the later iterative trial) to the files reviewed at [388bdde](https://github.com/arthurianresolve/technitiumdns-rs/commit/388bdde49b9ec67f9b5f7372e5472381879dbcf4).
The [iterative report](../../evidence/s05/resolver-spike-iterative-validation.json)
is pinned separately at [5dcb0fe](https://github.com/arthurianresolve/technitiumdns-rs/commit/5dcb0fe491798480590eb4ca8d2c461f5c59c16d).
For grouped digests, hash the listed files in the verifier's order, using
the repository-relative filenames and the two-space separator from
`sha256sum`. Hash the resulting lines, including line endings, with SHA-256.
For example, reproduce the S03 digest from the repository root.

```sh
(export LC_ALL=C; sha256sum evidence/s03/*.json | sha256sum)
```

Review changed cases, inputs, provenance and outcomes before updating a
pin. Keep prior records identifiable by commit. Rechecking a saved summary
does not measure a new binary or confer release MC/DC credit.

## Concurrent EDNS fallback reference

Run `bash tools/reference/capture_resolver_reply.sh --timeout-fallback-concurrent`
after committing the runner and comparator. It starts two isolated pinned
C# server processes, holds the plain retry while a DO=1 caller joins, and
checks both warm reads. The comparator rejects eight altered observations
and records the runner source, assembly identity, process IDs and ignored
raw-run digests in the reviewed
[summary](../../evidence/s05/resolver-timeout-fallback-concurrent-reference.json).
Keep the `reference-a.jsonl`, `reference-b.jsonl` and build output under
`.reference/`; only the normalized summary belongs in Git.

## Offline regression checks

At the reviewed commit the offline verifier accepted missing DNSSEC
outcomes, changed A records and an incomplete signed refresh trace. The
first view test also assumed a particular cold-cache result. Run the
following checks on a clean copy without updating any captured records.

```sh
python3 -B -m unittest discover -s tools/reference -p 'test_*.py' -v
python3 -B -O tools/reference/verify_evidence.py
```

- [Q033](test_compare_resolver_validation.py) checks 15 original DNSSEC results
  and [the reply tests](test_compare_resolver_reply.py) cover owner, class,
  address, TTL, alias and negative authority changes. The legacy AD behaviour
  is scoped to the [observed scenarios](../../evidence/s05/RESOLVER-REPLY.md).
  The [outbound HTTPS capture](../../evidence/s05/RESOLVER-DOH.md) checks
  HTTP/2, HTTP/1.1 fallback, certificate-name failure, media type and redirect
  handling with separate reference processes.
- [Q027](test_compare_resolver_signed_stale.py) checks the pinned Hickory
  question order, flags and counts. The recorded cache age at refresh must
  reach the 10-second signature boundary in the expiry control. The original
  and candidate use distinct [peer sequences](../../evidence/s05/RESOLVER-SIGNED-STALE.md).
  `bash tools/reference/capture_resolver_validation.sh --stale-retry` repeats
  the original capture with a 15-second failed-refresh interval; its frozen
  reply and provenance check runs in `verify_evidence.py`.
  `bash tools/reference/capture_resolver_validation.sh --stale-expiry`
  repeats the original short-signature trial twice in isolated processes.
  Its comparator checks RRSIG expiration against the first query time, the
  held refresh, client replies and five negative controls. The frozen result
  records the original's expired-signature AD answer separately from the
  stricter Rust expiry control.
  `bash tools/reference/capture_resolver_validation.sh --stale-aaaa`
  captures the directly covered signed AAAA case in six independent original
  server processes and applies the same five negative controls.
- [Q010](test_compare_resolver_views.py) checks every permitted cache outcome
  against its warm request count. [Archive and source controls](test_reference_integrity.py)
  include a deliberately wrong first blob under ordinary and optimized Python.

## Signed ECS reference capture

The optional `S05-ECS-001` signed validation capture uses an independent
Ed25519 verifier in its development-only comparator. Install its exact Python
dependency into an ignored environment, then run the source-isolated capture:

```sh
python3 -m venv .reference/ecs-crypto-venv
.reference/ecs-crypto-venv/bin/python -m pip install 'cryptography==43.0.0'
PATH="$PWD/.reference/ecs-crypto-venv/bin:$PATH" bash tools/reference/capture_resolver_validation.sh --ecs
```

The capture builds the peer and .NET runner from one recorded Git source
archive, with only their case-specific source files overlaid. The comparator
checks the archived files and imported Python helpers against recorded
digests, verifies the captured valid and altered leaf signatures using the
packet DNSKEY, and ties each client RRSIG to the selected peer packet. The
Python package is only needed for this capture and its comparator; ordinary
offline evidence replay, Rust builds and the daemon remain independent of it.

## Q027 TTL-zero ECS denial replay

The Rust replay reconstructs exact client queries and observed peer replies
from the reviewed synthetic inputs and verifies their original packet hashes.
It requires no .NET runtime or original raw capture. After the committed-source
two-process capture, export a development bundle into an ignored directory:

```sh
bash tools/reference/capture_native_ecs_zero_denial.sh
python3 -B tools/reference/replay_native_ecs_zero_denial.py \
  --export .reference/native-ecs-zero-denial-runs/capture.RUN \
  .reference/native-ecs-zero-denial-runs/export.RUN
python3 -B tools/reference/replay_native_ecs_zero_denial.py \
  --verify-export .reference/native-ecs-zero-denial-runs/export.RUN
```

Replace `capture.RUN` with the directory printed by the capture command and
choose a new `export.RUN` directory. Export first verifies both ignored raw
traces, the actual daemon binary and nine comparator controls. The bundle
contains `candidate-a.json`, `candidate-b.json`, `comparison.json`,
`raw-a.json` and `raw-b.json`. Each candidate's `raw_capture_file` and
`raw_capture_sha256` bind its own raw trace. The per-run raw filenames and
digests may differ; source and executable provenance must still match.

Keep the complete bundle under `.reference/`. After independent review,
publish only the typed candidate A/B reports and comparison in a new versioned
evidence directory. These reports omit local executable paths and raw packets;
the pair hashes the exact published reports. Keep `raw-a.json`, `raw-b.json`
and the retained daemon executable outside Git. A separately reviewed cache
observer record may accompany the typed reports.

The offline `--verify-export` check validates the typed pair, source binding,
file hashes and comparator controls using published evidence and checked-out
sources. Raw-packet and retained-binary checks occur before export; retain the
ignored capture and bundle for an independent reproduction. A successful export
does not approve a deviation or supply integrated S05 acceptance.

New zero-denial, timeout-fallback and plain-cache observer reports also carry
a versioned runtime source snapshot. Schema 3 records the committed files that
feed daemon builds, together with Cargo files, toolchain and `.cargo` settings.
Standalone `tests`, `benches` and `examples`, plus the reviewed separately
`#[cfg(test)]` source modules do not affect that manifest. Ignored untracked
captures under crate-local `.reference` directories are excluded from dirty
source checks; committed paths remain governed by the snapshot schema. A
benchmark, test-only module or ignored local report therefore does not
invalidate an unrelated runtime comparison. Schema 2 keeps its original
projection, and schema 1 reports remain verifiable against their original
full-tree hashes. Current-source checks
compare each snapshot with the projection defined by its schema, then compare
daemon inputs with the current commit. They still reject changed or untracked
runtime source, including vendor patches, and require the snapshot checker
itself to be committed. Earlier reports without any runtime snapshot can be
checked only as historical evidence; they cannot satisfy the current-source
gate.

## Q027 NS-only stale-referral cache observation

The [stale-referral record](../../evidence/s05/RESOLVER-STALE-REFERRAL.md)
includes a disposable source-overlay observer for the daemon cache at the prime
and NS-only refresh publication points. Run it from the repository root with
committed replay and observer sources:

```sh
bash tools/reference/capture_stale_referral_cache.sh
python3 -B tools/reference/verify_evidence.py
```

The wrapper builds a stock daemon and then an instrumented daemon from the
same detached commit. Each binary replays the frozen input in two fresh
loopback-only network namespaces. The wrapper checks the source overlay,
cache contents, retry state, process independence and stock-versus-instrumented
wire outcomes. It also exercises recovery after retry expiry and after stale
eligibility expires during backoff, checking the replacement entry and peer work.
Typed reports and normalized snapshots are written to
`evidence/s05`; build output and logs remain under the
ignored `.reference/` directory. This is a narrow state observation for the
unscoped UDP NS-only schedule, not S05 acceptance.

## S00 reference capture

The [S00 review](../../evidence/s00/review-2026-12-15/ACCEPTANCE.md) accepted
the paired TTL capture on 15 December 2026. Its [frozen answers](../../evidence/s00/review-2026-12-15/ttl-expected.jsonl)
are the reference for Rust replay. The pending status in the original
comparison reports the state at capture time. A new capture requires
its own review.

S00 uses a private .NET 10 SDK and the original upstream projects. No DNS
service is started for this capture.

```sh
bash tools/reference/bootstrap.sh
python3 -B tools/reference/check_s00_reproduction.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

Bootstrap preserves existing checkouts and rejects a different pin or tracked
changes. It installs SDK 10.0.405 only into `.reference/dotnet`, using Microsoft's
installer without editing PATH or host defaults. Prerequisites are Git, curl,
Python 3, bash and the platform libraries required by .NET 10. Network access is
needed for initial source, SDK and NuGet downloads. The recorded runtime is
10.0.16. Source, package cache, CLI state and raw observations stay in `.reference`.
The runner's generated bin/obj directories are ignored too.

The first capture creates package locks. Subsequent reproductions copy the
submitted `evidence/s00/locks` into the pinned source trees and enforce locked
restore. Runner dependencies are also locked. A changed graph must fail rather
than silently replace the recorded graph. The library projects build in Release,
AnyCPU with deterministic compilation and stable source path mapping. An explicit
full Rebuild verifies six project DLL digests in the same absolute directory.
The runner omits the checkout revision from its informational version and
must reproduce its own digest on rebuild. The [S00 workflow](../../.github/workflows/s00-reference.yml)
checks the six upstream binaries, both new processes, all 24 frozen TTL
results and five rejection controls. The [second-host run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/51048077644)
and the local replay both produced runner digest `81917d07…`. The original
[acceptance](../../evidence/s00/review-2026-12-15/reproduction.json) retains
its revision-bearing runner digest. Independent review remains open.

The exact executed arguments, exit codes and output digests are in
`evidence/s00/commands.json`. Unredacted commands and stdout/stderr remain in
`.reference/evidence/commands.jsonl`. Preserve this directory before reexecution:

```sh
mv .reference/evidence .reference/evidence-previous
python3 tools/reference/s00.py
```

Choose an unused archive name. The script refuses to overwrite a previous run.
It checks 576 ledger blobs, original-project builds, server ResolveReferences,
server copies, actual loaded reference identities and the assembly bound to
ZoneFile. All loaded assemblies, including framework assemblies, are inventoried.
The four non-Net references are explicitly loaded for identity auditing; that is
not evidence of use by the TTL methods. The server assembly is loaded as metadata;
no server object, socket or service is created. The published release was not tested.

Each capture invokes a fresh process with the unmodified seed JSONL. stdout holds
only typed outcomes. JSON decoding and operation validation sit outside the
upstream exception boundary. Only FormatException and OverflowException from the
upstream call can become outcomes; process failure, timeout or corrupt input is a
harness failure. The upstream library's evaluated arithmetic setting is recorded
separately from the runner's checked setting. The assembly control corrupts only
the expected Net digest and requires rejection, empty stdout and no provenance
file. Comparator controls report the actual rejection reason separately.

Raw observations, diagnostic streams, SDK/source trees, credentials and private
configuration must never be committed. Only inspected synthetic observations and
allowlisted provenance records belong in the repository. No production Rust code,
.NET production dependency, external skill dependency or MC/DC tooling is added.

### Scoped resolver and authority replays

These workflows run on selected changes to `dev` and support manual runs.
The probes edit disposable worktrees only. Keep the captured packets and
process logs private.

| Workflow | Evidence checked |
| --- | --- |
| [Original resolver](../../.github/workflows/scoped-original.yml) | 17 unsigned and four signed reference profiles against the pinned server |
| [Timer and publication checks](../../.github/workflows/scoped-timers.yml) | TCP and UDP refresh, cancellation, retry and durable zone publication before a live swap |
| [Cache fixtures](../../.github/workflows/scoped-fixtures.yml) | 13 publications including the signature-capable entry used by a plain client before and after a zero-TTL refresh |
| [Signed ECS](../../.github/workflows/signed-scope.yml) | Repeated signed replies, peer queries and separate checked and unchecked cache entries |
| [Original authority](../../.github/workflows/authority-original.yml) | Two captures each for authority, zones, routes, referrals and admission |

### S05 and S06 upstream DO comparison

The pinned referral and admission captures send upstream questions with DO
clear. Rust sets DO on its forwarded questions. Direct child queries keep DO
clear on both sides. The comparators check the bit before dropping random
transaction IDs.

After the pinned bootstrap in a disposable checkout, run
`bash tools/reference/capture_authority.sh routes`. In the private run
directory, inspect `review.json` under `cases.upstream_do`. Each entry
identifies the client exchange, peer and observed DO bit. The two processes
must agree, including on the bit. Compare the route and impact results with
[the frozen baseline](../../evidence/s06/native-routes-reference.json) and
the bit counts by peer with [the candidate](../../evidence/s05/resolver-native-route-do-candidate.json).
The frozen route baseline alone cannot establish the original DO bit.
Keep captures private and review any difference before changing the baseline.

Run `python3 -B -m unittest discover -s tools/reference -p test_recursive_do.py`
for offline observer controls. The [service replay](replay_recursive_service.py)
and [signed matrix](replay_signed_routes.py) still require separate daemon
runs. Track differing signature visibility under `S05-DO-UNVALIDATED-RRSIG`.
