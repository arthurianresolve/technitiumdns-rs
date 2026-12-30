# DNSCrypt decision reconciliation

## Administration source refresh at `ee75756b`

The [decision check](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52766113892/job/163318799745)
rejected a stale administration input digest. The [capture and independent replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52766114238/job/163318800857)
at the same revision rebuilt the plain and instrumented tests with Rust
1.99.1. The source trees, lockfile, observer and prior record matched
the capture manifest. All 57 protocol and 18 administration site maps
and both event digests matched the previous record.

The [refreshed record](decisions.json) updates both workspace digests,
the administration input digest and both administration executable
digests. The protocol input and executable digests are unchanged.
Compiled occurrences and skipped operands still need independent review.

## Tracked shared keys

The [hosted release run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52667144981)
at `051aa85e` captured and independently replayed the plain and instrumented
builds after the harness adopted tracked shared keys. Commit `aff56d66`
recorded the [earlier decision data](https://github.com/arthurianresolve/technitiumdns-rs/blob/aff56d66/evidence/dnscrypt/decisions.json). The operands and outcomes
reproduced at all 57 protocol and 18 administration sites. Source locations
and enclosing symbols changed. Compiled-occurrence reconciliation and
independent review remain open.

The [earlier release refresh at `4c12875b`](SOURCE-REFRESH-4C12875B.md)
retains its original build and event digests.

The [capture workflow](../../.github/workflows/dnscrypt-capture.yml) produces
a source-bound replacement when the committed record becomes stale. It runs
the plain and instrumented release capture, then repeats both builds in a
separate `--check` invocation. Its artifact retains the candidate record,
source identity and build logs. A capture does not update Git or grant
compiled-occurrence acceptance. Inspect the successful replay and source
binding before committing the replacement; the ordinary
[evidence workflow](../../.github/workflows/dnscrypt-evidence.yml) continues
to require fresh committed inputs. A failed or interrupted capture supplies
no replacement evidence.


The [release capture at `6d33d34d`](REVIEW.md#decision-replay-at-6d33d34d)
and an independent build reproduced 57 protocol and 18 administration
site maps. Both source checks passed. Independent review of the conditions
and their compiled occurrences remains open.

The [decision record](decisions.json) covers Linux x86_64 on Rust 1.99.1 with the DNSCrypt feature enabled and private roots disabled. The [refresh at `999407e`](SOURCE-REFRESH-999407E.md) reproduced 75 instrumented source sites and their prior event paths. Each section binds the Hickory protocol, network and resolver sources and manifests in its `inputs` digest. The `workspace` digest records the wider crate and fixture inputs. The workflow compiles and replays both sections. Use the symbol, path, line, ordered operands, invocations and paths from the record with the [review](REVIEW.md#decision-evidence). DC-TRACE-2 site IDs use the section and site name. An unnumbered invocation means the first. Shared decision obligations apply to each build.

| Requirement | Production site | Evidence and remaining work |
|---|---|---|
| S03-DC-001/002 | tdns-dnscrypt lib.rs, Certificate::read, validate_key and Shared | Separate signature error propagation and suite pattern arms from the Boolean suite check. Validate the coupled zero and torsion checks. Review the post-validation identity check, which has no observed true path for a valid prime-order key. |
| S03-DC-003 | server.rs, State::admit, Server::retain_keys and retire_at | Captured both capacity comparisons and retention operands. The chained pop patterns follow positive lengths and cannot return None under the held mutable borrow. Review this constraint and the per-entry expiry filters. Replay and admission are stateful. |
| S03-DC-004/005 | server.rs, legacy_discovery, receive_at and Reply::encrypt | Truncated input cannot supply the skipped fields. Review the fallback parse, pattern selection, cached key match, random extension loop and error propagation. Both budget paths, truncation and packet checks have runtime observations. |
| S04-DC-001 | stamp.rs and forwarding configuration | Reconcile nested label and byte predicates with their enclosing iterators. Review default port parsing and forwarding import transaction boundaries. |
| S05-DC-001/002 | client.rs, session and exchange | Real loopback cases exercise cold, warm, due, expired and older-certificate paths. The optional-session pattern, live clock, map_or error path, timeout match and second validity read require separate review. Individual predicate toggles cannot establish independence of the whole let chain. |
| S05-DC-002 | resolver backend, cache, reply, policy and shared ingress | Map route validation, source choice, view isolation, DNSSEC verdict, reply flags, admission and retry to the compiled daemon. The signed functional matrix does not supply these pairs. |
| S09-DC-001 | tdnsd crypt_admin.rs, Access::load and respond | Resolve file metadata coupling and changing iterators. Reconcile header predicates and nested Boolean expressions. Review HTTP parser patterns, role dispatch, channel completion and shutdown outcomes. |
| S14-DC-001 | tdnsd main.rs, dns.rs, lifecycle.rs and offline key utility | Review configuration tuple admission, signal and operator selection, read errors, replacement result, publication and expiry. Offline key command patterns and seed length are a separate binary. |
| S15-DC-001 | shared transport ingress.rs | Review the full-slot yield, task return, second admission check and teardown per listener. Load tests do not establish which condition controlled a branch. |

Before granting credit, reconcile source and compiled sites in both directions. Address singleton, match, asynchronous, macro, generic and error propagation cases explicitly. Retain independent review of fixed-input proofs and infeasible paths. Rebuild stale sections after changes and review the release denominator before computing a percentage. No risk decision or waiver is recorded.

The integrated EtchDNS forwarding runtime at `f81a7e3` refreshed the release-profile record after its admin build inputs changed. All 57 protocol sites, 18 admin sites and both event digests matched the preceding observations. [Integrated forwarding evidence](../s05/ETCHDNS-FORWARDING.md)
