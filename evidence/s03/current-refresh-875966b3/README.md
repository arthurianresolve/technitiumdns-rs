# Transport qualification of the material-improvement candidate

Both builds use the runtime at `875966b3`, with collector and parser source
hashes recorded separately. The [build](build.json), [summary](summary.json) and
[inventory](inventory.json.gz) record a fresh optimized condition-instrumented
Linux x86_64 daemon on the optional nightly-2026-11-09 compiler. An ordinary
Rust 1.99.1 default-feature daemon supplies independent application controls.
It uses a separate Cargo target and a frozen executable copy throughout capture.

The inventory contains 182 project Rust files, 24,253 source facts, 80 retained
compiler inputs and 77 project files emitted by LLVM. The 3,468 project branch
records reconcile to 3,159 exported occurrences and 309 named folds across
2,382 spans, with zero unexplained residuals. The 122 counterless functions
remain unmeasured. The release critical denominator and percentage remain unset.

The [mapping dispositions](mapping-dispositions.json) retain five zero-CFG
placeholders and five live mappings with 13 branch occurrences. Three symbols
have multiple physical counter blocks. In particular, resource quiescence has
three physical blocks; this campaign grants none of them observation or pair
credit. Each raw profile is reconstructed against its own executable.

| Scope | Instrumented processes | Ordinary processes | Candidate pairs |
|---|---:|---:|---:|
| [Admission options](client-admission-cli.json) | 10 | 10 | 4 |
| [Listener socket matching](listener-socket.json) | 12 | 12 | 4 |
| [HTTP physical records](http-physical.json) | 36 | 36 | 3 |

Every role and case runs twice in a loopback-only namespace. The actual HTTP
records are 4937 for completed streamed bodies and 10144 for header checks.
The executable's GNU build ID and raw data/name sections are independently
bound by the pinned physical-profile layout and checked against LLVM tools.
An undeclared oversized POST returns 413 before either size-check copy runs;
its missing upper-bound outcome remains open.

The [ordinary two-interface replay](multi-interface-udp.json) uses four daemons
across two repetitions and two isolated client links. All 16 replies match
destination, interface and policy expectations, including equal IPv6 link-local
addresses. Seven negative controls are rejected. The subsequently merged
[pinned-original comparison](../multi-interface-udp/README.md#pinned-original-comparison)
records both original and Rust observations on this topology at an earlier
Rust revision. Reconciliation with this candidate and independent review remain
open under Q045.

The [previous cohort](../current-refresh-4ca5ab89/README.md) is preserved and its
complete JSON/gzip group digest is checked separately. No old counter index or
accepted coverage credit transfers to this executable. Early setup attempts
outside a private namespace, an unfrozen ordinary path and an unsupported raw
profile layout were excluded. The initial raw HTTP profile was used to identify
the new layout and cross-check its build ID against the ELF image, followed by
a fresh complete capture. Raw packets, compiler streams and profiles remain
outside Git.

Use the [previous reproduction procedure](../current-refresh-4ca5ab89/README.md#reproduction)
with a new work directory and this cohort's paths. Development HTTP peers use
h2 4.3.0 and aioquic 1.3.0. The optional instrumented compiler and parser remain
separate from the locked Rust 1.99.1 daemon build. Run the default offline checks
and raw audits against the retained build and corresponding capture directory.
All 11 pairs remain candidates pending independent review; this report supplies
zero accepted pairs or denominator credit.
