# S03 release-profile harness observations

The [historical `64944a7e` campaign](release-profile-pairs-64944a7.json) is
preserved and archive-checked. The current-source repeat is recorded in the
[`accf4b56` harness campaign](release-harness-accf4b56/README.md). It repeats
the four candidate pairs without adding accepted coverage credit.

At runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`, a
development-only Rust runner linked `tdns-transport` under Cargo's optimized
release profile with pinned nightly condition mapping. The runtime crate tree
did not change. The [case source](../../tools/decision-coverage/s03_release_cases.rs),
[collector](../../tools/decision-coverage/s03_release_cases.py), and
[TLS 1.2 and classical TLS 1.3 peer](../../tools/decision-coverage/s03_tls12_peer.py) are outside the
daemon. The [observations](release-profile-pairs-64944a7.json) retain the
binary and build digests, source digests, one raw-profile digest per case,
export digests, application observations, a second isolated run, and seven
rejected negative controls. The first run was reconstructed from raw profiles
after the second build replaced the shared Cargo target binary; its own
measured binary was retained separately.

| Scope and condition occurrence | Cases | Application result | Pair state |
| --- | --- | --- | --- |
| `S03-EGRESS` · `connect_before`, `egress.rs:302`, deadline expired | `S03-EGRESS-DEADLINE-001/002` | Same default source and `127.0.0.1:54099` peer: one accepted TCP connection versus a timeout with no accept | Eligible singleton pair; independent review pending |
| `S03-TLS-POLICY` · `aws_lc_provider`, `crypto.rs:18`, require hybrid | `S03-TLS-POLICY-001/002` | Same synthetic certificate: default negotiated `dot` with a TLS 1.3 X25519-only peer; required hybrid rejected its classical group | Eligible singleton pair; independent review pending |
| `S03-TLS-POLICY` · `TlsTrust::from_pem_with_alpn`, `egress.rs:82`, TLS 1.3-only version selection | same | Default negotiated TLS 1.2 and `dot` with a TLS 1.2-only peer; required hybrid rejected it | Eligible singleton pair; independent review pending |
| `S03-TLS-POLICY` · `trust_digest`, `crypto.rs:29`, policy partition | same | Python SHA-256 calculation matched each observed digest; values differed | Eligible singleton pair; independent review pending |

Each pair uses two distinct passing processes of the same instrumented
binary and one evaluation of its named compiled occurrence per process. The
second run repeated the same branch counts and peer verdicts with a new
synthetic certificate. These are **release-profile harness** pairs. They do
not establish that the `tdnsd` release binary executed the same monomorphized
occurrences, and they do not supply a denominator or coverage credit for
other EGRESS or TLS policy decisions. The original C# comparison, Q031
connection-rotation observations, and hybrid TLS functional cases remain
separate from these structural measurements. The six-scope
[status](critical-coverage-status.json) remains unmeasured.

## Current-source requalification at `a6495687`

The previous `035e6622` harnesses became source-stale after later runtime
changes. Two new isolated builds of the [egress and TLS policy harness](release-harness-current-a6495687/README.md),
[UDP receive harness](receive-harness-a6495687/README.md) and
[listener TLS harness](listener-tls-current-a6495687/README.md) now bind to
`a6495687369a7cdc0669f13a57780d267bea6994`. Each raw-profile audit passed.
The release harness rejected seven controls in each run, and the UDP
receive harness rejected seven controls in each run. These are source-current
candidates with zero accepted pair credit; independent review and complete
six-scope release coverage remain open.

Reproduce with `python3 tools/decision-coverage/s03_release_cases.py`; use
`--replay` with the printed, ignored `.reference` run directory to recompute
the retained branch profiles. The optional `--target-dir` can reuse a pinned
nightly build directory. No TLS key or raw profile belongs in Git.
