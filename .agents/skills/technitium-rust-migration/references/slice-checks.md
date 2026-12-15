# Slice checks

Use the relevant row with the exit criteria in section 5 of the project architecture. Treat these probes as starting points. Link each assertion to evidence from the selected revision.

## Reference and workspace

**S00.** From the same plan revision, read the paired DnsServer and TechnitiumLibrary pins. Resolve project references, resources, local DLLs and package versions. Build the original .NET 10 projects together. Record SDK, runtime, flags, culture, checked arithmetic, source and loaded assembly identities, licence inventory and SBOM. A source build alone cannot establish equivalence to a published binary.

Locate `TechnitiumLibrary.Net/Dns/ZoneFile.cs` in the pinned library and verify the source blob against the file ledger. Call `ZoneFile.ParseTtl` and `ZoneFile.GetTtlString` directly. Use all 14 parse and 10 format seeds, preserving whitespace, case, trailing digits (`1h30` vs `1h30m`) and overflow. Capture outcomes twice. Check a one-second mutation, removal, duplicate and error replaced by a value. If no observed error or successful parse exists, leave the corresponding control open. Resolve open pilot requirements before accepting the baseline. The `S02-TTL-` prefix identifies the future Rust tests. For example, link `S02-TTL-003` and `S02-TTL-005` to the same trailing-unit requirement. Keep both observations even if one seems surprising.

**S01.** Verify manifest inheritance, locked builds, supported features, offline reader and the four controls. Exercise bounded queues, startup failure, shutdown with outstanding work, private management defaults and Linux test packaging. Run replay with the reference service absent.

## Behaviour probes

| Slice | First meaningful test and evidence |
| --- | --- |
| S02 | Replay real TTL code. Check `parse(format(t)) == t` with reproducible boundary values and held-out inputs. Test wire TTL and cache time separately. Round-trip ANAME 65280, FWD 65281, APP 65282 and opaque unknown records with exact type and payload bytes. Check suffix selection, legacy versions, unchanged import sources and malformed inputs. |
| S03 | Use real loopback sockets for UDP, TCP, DoT, DoH and DoQ. Verify framing, proxy trust, truncation, retry, limits, cancellation and hook order. Distinguish intentional drop from timeout. Check correlation before normalising IDs and verify signatures over original bytes. |
| S04 | Exercise overlapping IPv4 and IPv6 groups, listener precedence, allow before block, CNAME, regex differences and a failed refresh retaining the last valid rules. Include the two-view test below. |
| S05 | Before choosing a resolver, compare the pinned stable Hickory candidate and a mock through one adapter. Document delegation, forwarding, view, cache, cancellation, EDE and validation gaps. Seek the planned approval before custom iteration. Test positive, NODATA, NXDOMAIN, failure, prefetch, stale bounds and secure, insecure and bogus DNSSEC chains. |
| S06 | Compare local authority before recursive fallback, wildcards, delegation, negative answers, special zones, metadata and catalog state after reload. Repeat S04/S05 with the real authority before a pilot. |
| S07 | On isolated peers check NOTIFY, UPDATE prerequisites, serial changes, TSIG acceptance and rejection, AXFR/IXFR ordering and interrupted secondary recovery. Rejected actions must preserve state. |
| S08 | Reconcile response provenance with counters and dashboard totals. Saturate the log queue, then verify resource bounds, loss accounting, retention and redaction. |
| S09 | Expand registrations by method and include the fallback. On fresh disposable instances exercise permitted, denied and invalid requests. Compare status, relevant headers, typed payload or download bytes and state. Rehearse restore and cover the distinct UI and identity flows. |
| S10 | Test signing independently of S05 validation. Advance a controlled clock across rollover, retirement and recovery. Verify denial proofs, imported test keys and signed-zone interoperability. |
| S11 | Use only an isolated DHCPv4 segment. Compare lease, A and PTR state through import, renewal, expiry, failure and restart. |
| S12 | Trace first-party hook order and configuration migration per app. Record ABI limits. Check quotas, timeout and worker crash containment for optional runtimes. |
| S13 | Exercise identity, certificate changes, repeated and interrupted replication, catalog generations and promotion in a disposable cluster. Prove mixed-version operation separately. |
| S14 | Rehearse clean installation, upgrade, backup, restore and rollback on target Linux architectures with least privilege. Disclose platform gaps. |
| S15 | Reconcile the complete required case set against the release build. Review upstream drift, independent conformance and security reviews, SBOM, signatures, resource budgets and rollback evidence. |

## Two-view DNS test

Use controlled authorities before S06. Give the same name and type two distinct answers in two groups without public ECS. Issue concurrent cold requests, repeat warm, reverse arrival order, then change only one route. Track the internal policy view, route and validation generation separately from genuine ECS. Observe upstream calls, cache entries, request coalescing, response flags, RCODE, owner, class, type, RRsets, TTL, EDE and validation. Check that internal routing metadata stays private. Cancel one of two same-view waiters. The remaining waiter must complete. Advance time across expiry and the stale deadline. Record cold, warm and post-change results separately.

## API and standards accounting

At plan revision 0.2, 142 dual-method registrations and three POST-only registrations give 287 method/path pairs plus a fallback. Recompute from the selected inventory. Classify side effects even for GET. For `/api/zones/records/add` exercise each method separately with synthetic roles. After each action use an independent read-authorised identity at `/api/zones/records/get` to check the difference from the initial zone. Verify no change for a denied write. Track an explicit disposition for every pair and the fallback.

For each applicable entry in the RFC and draft inventory (82 in revision 0.2), record document status, successor, normative section, scope, test and observed result. Distinguish conformance from upstream behaviour. Keep unresolved conflicts visible for review.

## Decision coverage

Target 100% MC/DC for project-owned recursion access, policy precedence, view isolation, DNSSEC status, update and transfer authorisation, migration and authentication decisions. Enumerate decisions from actual Rust expressions. Assign condition occurrence IDs, record evaluated, skipped and infeasible paths separately, and link each independence pair to executed test IDs and a candidate revision.

For example, for a hypothetical `permitted && same_view` decision, plan the following inputs. The underlying second input stays true in A even though evaluation short-circuits.

| Test | permitted | same_view input | Evaluated result |
| --- | --- | --- | --- |
| A | false | true (skipped) | false |
| B | true | true | true |
| C | true | false | false |

A/B targets `permitted` and B/C targets `same_view`. State the MC/DC variant and justify treatment of skipped operands and coupled conditions. A planned truth table earns no coverage. Validate `rust-MCDC` against representative compiled expressions before relying on it. Keep any instrumented toolchain separate from the MSRV build. Synthetic demonstrations and line coverage earn no MC/DC credit. Report verified pairs, unsupported decisions and outstanding gaps explicitly.

## Pilot and measurement

Require S00–S06 plus the relevant S08/S09 and S14/S15 checks for the declared pilot scope. Keep DHCP and cluster participation disabled until separately verified. Run reference and candidate benchmarks as separate processes on the same dedicated host with matched CPU, workloads, transports, DNSSEC, upstreams, policy and cache conditions. Record repeated cold and warm runs, confidence intervals, throughput, latency percentiles, CPU, peak RSS, hits and errors. Compare against agreed budgets. Never extrapolate performance from a replay pass.
