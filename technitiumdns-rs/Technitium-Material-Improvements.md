# Material improvements and implementation follow-through

These sixteen recommendations began at `9a58c9bb`. The [architecture](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) keeps S01 and S03–S06 open. Q046–Q049 cover resource reporting, feed edits, authority views and live approval. Earlier reviews apply to the builds they assessed.

Complete the S05/S06 integrated review before advancing to S07. Candidate regressions, original-server comparisons and independent acceptance are separate checks.

| Slice | Recommendation | Implementation in this increment | Remaining work |
|---|---|---|---|
| S00 | Identify campaigns affected by input changes | The [freshness report](../tools/reference/evidence_freshness.py) checks 18 registered campaigns for changes to committed and local inputs, missing paths and ignored Cargo configuration. | [Requalify affected captures](#campaign-freshness). Add historical and target-host performance campaigns and record build-environment identities. |
| S01 | Consolidate resource budgets and shutdown reconciliation | [Version 3 reports](#resource-reports) sample native and explicit-peer work, cache charges, client admission and managed upstream ownership. | Q046 requires original telemetry and independent review. Default Hickory pooling, unbudgeted sockets and future application tasks remain unmeasured. |
| S02 | Expand codec property testing and fuzzing | A deterministic 10,000-example test checks ANAME, FWD and APP fields and opaque extensions through decode and re-encode | Independent signed-message and transfer-boundary extensions belong to S07. Existing bounded fuzz targets remain available. |
| S03 | Close current-source DoT handshake replay mapping | The [current listener TLS campaign](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) isolates deadline expiry and handshake success as separate source conditions across five cases, two builds and twenty replayed profiles. | All four candidate pairs remain pending independent review; this harness carries no daemon release credit and does not close Q037 or the S03 denominator. |
| S04 | Preserve edits during refresh | [Feed generations](#feed-configuration-and-resource-diagnostics) reject obsolete downloads after URL, parser or enabled-state changes, including A-to-B-to-A edits. | Review Q047. S09 must still publish group assignments and durable configuration atomically. |
| S04 | Read-only policy simulation | Existing policy reports and impact fixtures retained | Full group/rule/CNAME simulation and the operator interface remain open for S08/S09 integration. |
| S06 | Client-specific authoritative views | Immutable per-view zones, longest-prefix selection, IPv4/IPv6 clients, atomic persistence and per-view diff/removal review | Listener/key selection, current integrated compatibility comparison and independent review remain open. |
| S06 | Online zone review and publication | Opt-in private Unix control socket serves preview and digest/base-generation approval through the existing durable writer | Operator identity and RBAC integration belong to S09. Rejected reviews leave active data intact. |
| S07 | Transactional transfers and deadline-aware refresh | Original transfer and UPDATE evidence retained | Implement after S05/S06 integrated review. Include serial arithmetic, TSIG, interrupted transfers, expiry and restart. |
| S08 | Bounded query provenance and history | Transport and resolver diagnostics remain available | Record real decision attribution, redact before persistence, and verify retention, cardinality, pagination and drop counts. |
| S09 | Transactional configuration | Existing authority transactions and new local online controls form an input | Complete v15 API contracts, permissions, activation, listener rollback, import and cold-restart recovery. |
| S10 | Durable signing-key lifecycle | Resolver validation evidence retained | Implement authoritative signing, parent-DS confirmation, rollover, retirement and controlled recovery after prerequisites. |
| S11 | Lease-owned DNS reconciliation | Ownership scenarios retained in Q032 | Implement isolated DHCPv4 leases and A/PTR ownership reconciliation after prerequisites. |
| S12 | Versioned app contracts and isolation | Native hook ordering retained | Complete first-party contracts, quotas, cancellation and extension failure handling after prerequisites. |
| S13 | Generation-based replication and recovery | Q030 scenarios retained | Implement shared/local field ownership, atomic checkpoints, idempotent retry, promotion and mixed-version trials. |
| S14 | Installed-service recovery on both architectures | Existing disposable install-root tests retained | Verify booted x86-64/ARM64 systemd hosts, interrupted migration, resolver state, upgrade and rollback. |
| S15 | Automated release qualification | CI emits the campaign freshness report and runs its mutation tests | Complete current-source replays, independent deviation decisions, measured condition coverage and target-host performance budgets. |

## Campaign freshness

The [validation lifetime correction](../evidence/s05/denial-corpus-647fc959/README.md)
at `647fc959` reopened [runtime qualification](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness).
At `867d4f8b`, four of 18 registered campaigns passed. These covered
[integrated forwarding](../evidence/s05/integrated-forwarder-d91aae8d/README.md)
and [three transport harnesses](../evidence/s03/receive-harness-d91aae8d/README.md).
The integrated verifier passed Q045 and forwarding, then stopped at the
S03 transport inventory. Three of 33 later S05 checks passed separately.
Earlier results below apply to their recorded builds.

### Earlier campaigns

At `6b3261d7`, 13 of the 18 [registered campaigns](../evidence/campaign-inputs.json) passed their individual checks. The five transport inventory, mapping and profile checks still need requalification. Each report retains its producer commit.

| Campaigns | Recorded evidence | Required follow-up |
|---|---|---|
| Nine resolver and authority campaigns and one integrated forwarder | [Companion replays](../evidence/s05/RESOLVER-REPLAY-57dc821a.md) and [integrated forwarding](../evidence/s05/integrated-forwarder-608c18b5/README.md) | Review recorded differences and repeat the affected [integration schedules](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) after runtime changes. |
| Five transport checks | [Inventory, mapping and three profile groups](Technitium-Rust-Decision-Coverage.md#transport-and-listener-evidence-at-06127c1f) | Requalify current-source inventory and listener evidence; review eleven proposed pairs, duplicate counter blocks and unmeasured functions. |
| Egress and TLS harness | [Eight current profiles at `30cd01f2`](../evidence/s03/release-harness-current-30cd01f2/README.md) | Independently review four candidate pairs. |
| UDP receive harness | [Twelve relocated profiles at `70cfa3fb`](../evidence/s03/receive-harness-70cfa3fb/README.md) | Independently review the receive and truncation pairs. |
| Current listener TLS | [Twenty profiles at `22a45fd9`](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) | Four candidate pairs remain pending independent review; the harness now tracks the full runtime in the input registry. |

At `6b3261d7`, the [full verifier](../tools/reference/verify_evidence.py) passed Q045 and integrated forwarding, then stopped at the S03 inventory's runtime check. The [DNSCrypt input check](Technitium-Rust-DNSCrypt.md#local-branch-integration) runs separately from registered replay campaigns.

All [32 later S05 checks](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) passed separately, including the [12 ECS route and view comparisons](../evidence/s05/ECS-ROUTE-REPLAY-608C18B5.md), [signed denial replay](../evidence/s05/denial-corpus-608c18b5/README.md) and [VM108 mixed-TTL replay](../evidence/s15/vm108-cache-608c18b5/README.md). These checks are outside the 18 registered campaigns.

## Authority views

An optional `views` array extends the existing authority manifest. A view has a unique name, canonical client prefixes, its own `zones` and an optional `locally_served_zones` flag. The default `zones` apply to unmatched clients. A matched view supplies the whole authoritative namespace for that client. An absent zone in that view can continue through the existing recursive path. It cannot expose a default authoritative zone.

```json
{
  "generation": 1,
  "zones": [],
  "views": [
    {
      "name": "office",
      "clients": ["192.0.2.0/24", "2001:db8::/32"],
      "zones": [
        {
          "origin": "example.org.",
          "serial": 1,
          "primary": "ns.example.org.",
          "records": [
            {"name": "host.example.org.", "type": "A", "ttl": 60, "value": "192.0.2.8"}
          ]
        }
      ]
    }
  ]
}
```

The longest matching prefix wins regardless of declaration order. IPv4-mapped clients use IPv4 identity. Duplicate prefixes and names, IPv4-mapped prefix aliases, prefixes with host bits, empty client sets and invalid identifiers are rejected. The complete manifest is limited to 8 MiB, 128 views, 1,024 prefixes, 4,096 zones and the existing shared name budget. No TSIG-based view selection is claimed.

One publication commits the default namespace and all views. Existing serial and ownership checks apply within each retained view. Queries that pin an older snapshot retain that complete generation. Preview identifies view assignment and local-zone changes, plus per-view RRset changes. Removing a scoped zone requires `--confirm-remove-view VIEW ZONE` during approval.

## Online authority review

Add `--authority-state STATE_DIR --authority-control` to the [daemon configuration](../crates/tdnsd/src/main.rs). Use a private directory with mode 0700. The local [Unix socket](../crates/tdnsd/src/authority_control.rs) is `STATE_DIR/authority-control.sock` with mode 0600. Online commands use the running resolver configuration and reject a separate `--resolver-config`.

```sh
tdnsd authority preview --online --state STATE_DIR --manifest CANDIDATE_JSON
tdnsd authority approve --online --state STATE_DIR --manifest CANDIDATE_JSON --sha256 REVIEWED_DIGEST --base-generation REVIEWED_GENERATION
```

Use the digest and base printed by preview. Include every requested removal confirmation. Preview stages no durable data, so abandoning it leaves the active generation intact. A changed candidate, stale base or missing confirmation fails approval. The existing publication writer rechecks snapshot identity under its lock, admits the rename only after validation and finishes durability after admission. DNS readers continue on immutable snapshots during the operation.

Control input and output are bounded and use read/write deadlines. The daemon joins the publication writer even when the operator disconnects. If a complete approval loses its reply, inspect the active generation before retrying. Regular files and symlinks at the socket path are preserved and cause startup rejection. Clean shutdown removes only the socket inode owned by this service. A stale socket can be recovered after the exclusive store lock has been acquired.

## Feed configuration and resource diagnostics

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) implements the library part of [Q047](Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh). It uses the same source/parser-specific cache files as ordinary refresh. Editing the configuration does not wait for HTTP. A download records its configuration generation and checks it again under the writer lock before publication. Disabling a feed removes it from readers while retaining its last usable cache. Re-enabling the same source restores those rules. Replacing the source selects its separate validator and cache. Persistence of the configuration itself belongs to the future management transaction.

## Resource reports

Enable `--resource-report` for [Q046 and `S01-RESOURCE-001`](../evidence/material-improvements/README.md#consolidated-resource-reporting-at-909a835d). On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1005-L1016) appends a running report to the usual counters on standard error. After joining services the daemon [waits up to 100 ms](../crates/tdnsd/src/main.rs#L1029-L1052) for monitored resolver work to settle, then reports shutdown state. Without this option neither report is emitted.

| Record | What the sample establishes |
|---|---|
| [`resource_budget version=3`](../crates/tdnsd/src/main.rs#L1055-L1105) | Phase, ingress limits, request size, encrypted-client limits and process RSS in bytes where available. Listener-specific ingress ownership is unavailable. Linux reads `/proc/self/status`. RSS has no configured hard budget. |
| `client_admission` | Successful samples use the existing version 1 counters. Busy or poisoned registries emit `unavailable=true reason=busy_or_poisoned`. |
| [`native_resource_budget version=3`](../crates/tdns-resolver/src/pool.rs#L608-L720) | Workers, configured foreground queue allowance, foreground flight ceiling and sampled acquisition waiters, flights, background, prefetch and refresh permits, cache charges, failure entries, expiry records and failure TTL. The native failure byte limit is unconfigured. Opt-in authenticated validation reuse reports configured per-route limits and sampled entries/charges. Hickory's internal resolver caches remain unavailable. |
| [`forwarder_resource_budget version=2`](../crates/tdns-resolver/src/forwarder_resources.rs) | Active and queued work, waiters, single- and multi-target flights, answer and failure cache charges and expiry records. Clones across peers and views share one capacity domain. |
| `resource_unmeasured version=2` | Process RSS, socket-buffer and file-descriptor budgets are unconfigured. Encrypted pool residency, Hickory internal validation cache use and non-QUIC retirement are unavailable. |

Both resolver records use `sampling=best_effort`. A missing mode emits `unavailable=true`. Busy or poisoned collections report unavailable values. Cache byte charges measure admission accounting. A sampled cache may contain entries while the resolver is quiescent.

[Managed upstream counters](../crates/tdns-transport/src/connection_pool/resources.rs) report aggregate and endpoint reservations, claims and waiters, plus specifically identified QUIC draining reservations. Other protocol retirement is unavailable; DoH driver teardown remains represented by its outstanding reservation and claim. A reservation can belong to a caller waiting for aggregate capacity. These independently sampled counters cannot establish a physical socket total. Monitors retain accounting state without retaining pools or changing reuse. Check for idle or draining connections, outstanding work and missing required samples when `quiescent=false`. A true value applies only to that resolver and its managed connections. Other upstream owners remain unavailable.

## Verification and acceptance

The [implementation evidence](../evidence/material-improvements/README.md) records commands, observed results and failures. Candidate-only tests supply no new original-server observations. Intended extensions are pending entries in the compatibility register. Condition-level measurements and independent review remain open. The next production slice remains S07 after the required S05/S06 integrated review.
