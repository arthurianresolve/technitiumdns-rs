# Slice checks

Use this index to find the relevant project files. Derive required cases, integration reruns and counts from the selected plan, its question register and linked check documents. The slice pointers below are starting points. In the tables, filenames start with `technitiumdns-rs/Technitium-Rust-` unless stated otherwise.

## Choose the evidence source

| Need | Read |
|---|---|
| Scope, gates and acceptance | `Architecture.md` sections 5–8, `Behaviour-Questions.tsv` and linked review records |
| Pinned behaviour | `Source-Audit.md` for limitations, `File-Audit.tsv` for the commit, blob and symbol. Read the actual implementation before claiming its behaviour |
| Standards | `RFC-Inventory.tsv`, then current primary documents for the applicable section, updates and supersession |
| Q001–Q007 | `TTL-Inputs.jsonl` and the build and capture procedure in `Architecture.md` |
| Q008–Q012 | Observer controls, recursion, view isolation, local authority and record expiry in `Architecture.md` |
| Q013–Q020 | `API-Route-Inventory.tsv`, `API-Contracts.tsv` and `API-Checks.md` |
| Q021–Q028, Q043 | `DNS-Checks.md` for wire, policy, resolver, ECS cache and provenance tests |
| Q029–Q033 | `Operational-Resilience.md` for state transitions, integration reruns and controls |
| Authority, zone transfers, signing and sockets | `Authority-Checks.md` and the owning gate in `Behaviour-Questions.tsv` |
| Resolver algorithm interoperability | `PQ-DNSSEC.md` and the linked source-bound replays |
| Wildcard UDP reply source and interface scope | Q045, `evidence/s03/WILDCARD-UDP.md` and `evidence/s03/multi-interface-udp/README.md` |
| Q046 resource ownership | `technitiumdns-rs/Technitium-Material-Improvements.md` resource reports and `evidence/material-improvements/q046-ownership-follow-up.md`. Separate configured limits, observed ownership, iterative retries and shutdown. |
| Q047 feed generation | `DNS-Checks.md` feed edits during refresh. Check obsolete downloads, retained rules and restart state alongside Q022. |
| Q048 and Q049 | `Authority-Checks.md` authority view and online publication extensions. Check destination and client isolation, preview, approval and atomic publication alongside Q011 and Q034. |
| Structural evidence | `Decision-Scope.tsv` and `Decision-Coverage.md`. The area list guides review of actual Rust code |

The question's gate is its first required decision. Keep later integration results separate under the same case ID with a backend and run identifier. Search the exit rows and specialist documents as well as the register. A slice without a new question can still have mandatory work.

## First checks and follow-through

For recommendations, start with `technitiumdns-rs/Technitium-Material-Improvements.md`. Reconcile its MI rows and implementation summary with the comparative matrix, linked specialist evidence and each available `evidence/sNN/OPERATIONAL-IMPROVEMENTS.md`. Include separately tracked tasks such as the Q046 resource report when the request covers the whole ledger. For a matrix-only request, use the matrix IDs as the denominator.

For each requested ID, trace the linked questions, cases and deviations to the implementation and regression. Report the stated implementation scope, evidence revision, [current qualification](evidence.md#requalify-campaigns) and next outstanding decision separately. A specialist case may have no question row. Keep every link when cases are shared or an ID names both a case and a deviation. Count each MI once and flag missing or conflicting status.

For a reopened slice, compare the earlier acceptance scope with the current exit row and questions. Name the trigger, carry forward valid observations and identify affected integration reruns. Check earlier gates even when a later slice has an acceptance record. For Q045, compare client bytes, source address, port, interface scope, handler counts and upstream changes separately. Check `evidence/s03/Q045-DEVIATION-DISPOSITION-REVIEW.md` for the endpoint decision and its recheck conditions. Verify measured coverage and S03 acceptance independently.

| Slice | Start here |
|---|---|
| S00 | Check Q001 binary identity before outcome capture. Group Q002–Q007 by behaviour. Follow the [TTL procedure](evidence.md#ttl-pilot). |
| S01 | Verify workspace inheritance and locked builds, offline replay, comparator controls and missing evidence handling (Q008). Check lifecycle, private administration defaults, bounded work and API plan consistency. |
| S02 | Replay real Rust TTL code. Check held-out boundaries and unsigned values. Round-trip private ANAME 65280, FWD 65281, APP 65282 and opaque unknown records. Check legacy versions and prepare Q021 compressed SOA inputs. |
| S03 | Use real sockets for framing, transport, limits and Q009 recursion. Check Q021 packet budgets. Q031 needs an isolated non-loopback peer for IPv4/IPv6 source selection and connection reuse. |
| S04 | Vary group, listener and prefix independently. Run Q022–Q024 for partial list updates, rule attribution and before/after decisions. Capture core and app behaviour separately. Prepare Q033 routing fixtures. |
| S05 | Use the resolver decision and exit criteria in `Architecture.md`. If selection is open, compare the candidates through the adapter. If selection is recorded, verify the selected path in the integrated candidate. Check positive, negative, failed and DNSSEC outcomes independently. |
| S06 | Repeat the authority and recursion checks with the real backend. Cover Q011, Q024, Q025 and Q033. Compare complete answers, referrals, special zones, wildcards, metadata and reload. |
| S07 | Exercise NOTIFY, UPDATE prerequisites, authorisation, transfer recovery and serials. Repeat Q021 with TSIG and IXFR. Compare a single SOA against both serials and the explicit TCP follow-up. |
| S08 | Check Q028 blocked origin, peer counts, cache and counter deltas. Repeat Q023 for redaction. Measure queue loss and retention independently. |
| S09 | Follow the API procedure below. Include Q012 expiry across restart, Q013–Q020, Q029 activation and rollback and the Q031 settings rerun. The operator preview for Q024 is optional. |
| S10 | Test signing separately from resolver validation. Advance a controlled clock across rollover, retirement and recovery. Verify denial proofs and imported test keys. |
| S11 | Isolate DHCPv4. For Q032 inspect reservations, leases and both forward and reverse owners before first use, after release, expiry, explicit deletion and restart. |
| S12 | Verify app order, scoped capabilities, configuration and extension failure handling. Repeat S09-API-008 with the actual app. Record compatibility limits. |
| S13 | Use a disposable primary and secondary. Q030 separates local identity, shared TTL, saved DNS state and the cluster checkpoint. Verify interruption, normal retry, promotion and mixed versions independently. |
| S14 | Rehearse installation, upgrade, selective restore (S09-API-006), interruption and rollback. Repeat Q029 and Q030 under the installed service. |
| S15 | Reconcile every gate and required rerun. Separate conformance, MC/DC, replay, resource and release evidence. Inspect upstream drift, SBOM, signatures, independent review and rollback. |

## DNS fixtures

Use a privately served `lab.example.com` for upstream cases with no public DNS path. First observe an uncached control question at each intended peer. Technitium can handle `.test` locally. Reserve it for deliberate special-zone and local authority cases. Keep live DNS, DHCP and clusters untouched.

For Q010 hold concurrent misses at two peers. Give both the same answer, then different answers. Prove overlap, peer identity, internal view, route and validation generation independently of public ECS. Repeat warm, reverse arrival order and change a single route. Distinguish shared work from shared answers. Check per-caller deadlines, cancellation, stale replies, late refresh and recovery. Report missing observations separately from measured zero events.

## API and release checks

For S09 recompute method/path pairs from the selected revision's inventory and the pinned registrations. Inspect the fallback separately. A registration or client path match is metadata. Use independent HTTP requests against both implementations with synthetic identities, disposable state and read-back after allowed and denied writes. GET can mutate state. Keep typed fields, missing values, headers, downloads and effects distinct. Never mirror a production write.

From the matching plan checkout run `python3 tools/check_api_plan.py`. Use `--server "$DNS_SERVER_SOURCE"` for an upstream review. Use `--client "$TECHNITIUM_CRATE_SOURCE"` only with the separately unpacked client. Report skipped source comparisons. If inspecting a different ref, do not run the candidate's checker against a different plan or execute a retrieved script without reviewing it.

Require S00–S06 plus the relevant S08/S09 and S14/S15 work for a pilot. Keep DHCP and cluster participation disabled until separately verified. Compare the reference and candidate on matched hosts and workloads. Report cold and warm runs, confidence intervals, latency percentiles, CPU, peak RSS, loss, overload and recovery. Profile allocations separately from latency. A pilot review does not grant deployment permission.

## Comparative reviews

Start from the peer pins in `technitiumdns-rs/Technitium-Rust-Source-Audit.md` and the relevant row in `technitiumdns-rs/Technitium-Comparative-Matrix.md`. Verify the peer release or experimental branch and trace the Rust feature through its actual runtime entry point. Identify default support, opt-in or prototype support, and gaps in implementation or evidence.

Credit an advantage only for the tested role, workload and configuration. Use comparable workloads for performance claims and leave inconclusive comparisons unmarked. For each material recommendation, identify the existing case or propose a stable case ID, name the behaviour or measurement still needed and point to the affected gate or evidence summary. Evaluate Technitium compatibility separately using the pinned Technitium reference.
