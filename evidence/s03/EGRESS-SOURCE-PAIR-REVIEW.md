# S03 outbound source validation conditions

At runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`, the
[development-only runner](../../tools/decision-coverage/s03_egress_validation_cases.rs)
called `OutboundSources::new` once per process under the optimized nightly
release profile. The [collector](../../tools/decision-coverage/s03_egress_validation_cases.py)
ran twelve synthetic IPv4/IPv6 source cases twice, retained 24 raw profiles
in ignored `.reference/s03-egress-validation.iwwo3j8b`, and replayed all 24
against the retained binary. The [observations](egress-source-pairs-e6cfebf.json)
retain source, harness, collector, scope-map, binary, profile and export
digests and the application verdict for every case.

| Source condition | Compiled location | Valid control | Rejected input |
| --- | --- | --- | --- |
| IPv4 unspecified | `egress.rs:180:34` | `IPV4-VALID` | `IPV4-UNSPECIFIED` |
| IPv4 multicast | `egress.rs:180:57` | `IPV4-VALID` | `IPV4-MULTICAST` |
| IPv4 broadcast | `egress.rs:180:78` | `IPV4-VALID` | `IPV4-BROADCAST` |
| IPv6 unspecified | `egress.rs:183:17` | `IPV6-VALID` | `IPV6-UNSPECIFIED` |
| IPv6 multicast | `egress.rs:184:24` | `IPV6-VALID` | `IPV6-MULTICAST` |
| IPv4-mapped IPv6 | `egress.rs:185:24` | `IPV6-VALID` | `IPV6-MAPPED` |
| IPv6 link-local | `egress.rs:186:25` | `IPV6-VALID` | `IPV6-LINKLOCAL-ZERO` |
| Link-local scope absent | `egress.rs:186:55` | `IPV6-LINKLOCAL-SCOPED` | `IPV6-LINKLOCAL-ZERO` |
| Nonzero source port | `egress.rs:187:24` | `IPV6-VALID` | `IPV6-PORT` |
| Nonzero flow information | `egress.rs:188:24` | `IPV6-VALID` | `IPV6-FLOWINFO` |

Each row has `0/1` then `1/0` for its named actual compiled condition
occurrence, with one function evaluation in each process. The harness asserts
success for valid controls and `InvalidInput` for each rejected source. Other
configured fields stay fixed per pair. For early `||` operands, later
operands are skipped after the target fixes the decision; the normalized
record keeps their `0/0` counts distinct from observed false. The two outer
IPv4/IPv6 rejection decision outcomes at `egress.rs:180:12` and `181:16` are
recorded separately and do not add condition-pair credit. LLVM emitted the
outer function and its IPv4/IPv6 closures as separate symbols; each row is
bound to its own symbol, not inferred from a file total.

These are ten eligible **harness** masking pairs pending independent review.
They cover validation only. Source availability, actual bind success or
failure, address-family selection, connection reuse and rotation remain open,
as does reconciliation with the compiled `tdnsd` occurrence. The
[six-scope status](critical-coverage-status.json) therefore keeps the release
denominator and percentage unmeasured.

Reproduce with `python3 tools/decision-coverage/s03_egress_validation_cases.py`,
then pass its printed directory with `--replay` to recompute the 24 profiles.
The raw profiles and binary stay ignored.

## Pinned daemon release validation

The [daemon source record](egress-source-daemon-pairs-72b75e2.json) repeats
eleven synthetic CLI inputs twice, with a separate `tdnsd` process and raw
profile per input. Valid sources started a loopback daemon and exited cleanly;
invalid sources exited with code 2 and the exact configured-source error.
The [collector](../../tools/decision-coverage/s03_daemon_egress_sources.py)
replayed all 22 profiles from the pinned release binary and matched each
condition to its compiled `OutboundSources::new` occurrence. Nine conditions
in the table above have one-evaluation 0/1 versus 1/0 daemon pairs, pending
independent review. The IPv6 flow-information condition at `egress.rs:188:24`
remains harness-only: the CLI can construct an IPv6 address, scope and port,
but it cannot set nonzero flow information. No flow-information daemon pair
is claimed. These cases test validation, not successful outbound binding or
connection reuse. Raw profiles remain under ignored `.reference`.
