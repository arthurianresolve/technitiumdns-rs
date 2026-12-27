# Material improvements outside S03 and S05

The implementation starts from published `dev` at `9a58c9bb`. The complete request covers the sixteen recommendations below. This record tracks implementation and verification separately from slice acceptance.

The architecture requires fresh S05/S06 integrated review before advancing to S07. That review remains open. Later slice implementations remain subject to their prerequisites, original-server comparisons and independent review. No accepted historical slice is reclassified by this work.

| Slice | Recommendation | Implementation in this increment | Remaining work |
|---|---|---|---|
| S00 | Identify campaigns affected by input changes | [Freshness report](../tools/reference/evidence_freshness.py), seventeen registered current-source entry points, changed committed and working inputs, missing paths and ignored Cargo configuration. The S03 egress/TLS and UDP receive campaigns now use the captured runtime baseline and exact collector input paths. | Requalify the other fifteen registered runtime campaigns, add historical and target-host performance campaigns and record build-environment identities. An unchanged input report grants no execution or approval credit. |
| S01 | Consolidate resource budgets and shutdown reconciliation | Native and explicit-peer work, charged caches, client admission and project-managed upstream reservations, waiters and retirement are sampled using `--resource-report` on SIGUSR1 and shutdown | Future application tasks and upstream sockets outside the project-managed connection budget remain unmeasured, including default Hickory pooling. Linux process RSS is sampled when available. |
| S02 | Expand codec property testing and fuzzing | A deterministic 10,000-example test checks ANAME, FWD and APP fields and opaque extensions through decode and re-encode | Independent signed-message and transfer-boundary extensions belong to S07. Existing bounded fuzz targets remain available. |
| S04 | Preserve edits during refresh | ManagedFeed configuration generations reject obsolete downloads after URL, parser or enabled-state changes, including A-to-B-to-A edits | The S09 management transaction must atomically publish group membership and durable configuration. The new library API does not provide that management endpoint. |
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

Start the daemon with its existing DNS configuration, a private durable authority directory and `--authority-control`. The directory must have mode 0700. The socket `authority-control.sock` has mode 0600. It is local to the daemon host and uses the daemon's configured forwarder identities.

```sh
tdnsd authority preview --online --state STATE_DIR --manifest CANDIDATE_JSON
tdnsd authority approve --online --state STATE_DIR --manifest CANDIDATE_JSON --sha256 REVIEWED_DIGEST --base-generation REVIEWED_GENERATION
```

Use the digest and base printed by preview. Include every requested removal confirmation. Preview stages no durable data, so abandoning it leaves the active generation intact. A changed candidate, stale base or missing confirmation fails approval. The existing publication writer rechecks snapshot identity under its lock, admits the rename only after validation and finishes durability after admission. DNS readers continue on immutable snapshots during the operation.

Control input and output are bounded and use read/write deadlines. The daemon joins the publication writer even when the operator disconnects. If a complete approval loses its reply, inspect the active generation before retrying. Regular files and symlinks at the socket path are preserved and cause startup rejection. Clean shutdown removes only the socket inode owned by this service. A stale socket can be recovered after the exclusive store lock has been acquired.

## Feed configuration and resource diagnostics

`ManagedFeed::reconfigure` is the candidate library boundary for S09. It uses the same source/parser-specific cache files as ordinary refresh. Editing the configuration does not wait for HTTP. A download records its configuration generation and checks it again under the writer lock before publication. Disabling a feed removes it from readers while retaining its last usable cache. Re-enabling the same source restores those rules. Replacing the source selects its separate validator and cache. Persistence of the configuration itself belongs to the future management transaction.

With `--resource-report`, SIGUSR1 emits configured ingress and encrypted-client limits, observed client ownership and native or explicit-peer resolver resources. Shutdown samples the same resources after joining services and allows up to 100 ms for worker cleanup. `quiescent=false` exposes remaining ownership or unavailable collection samples. Semaphore samples and cache state are not one multi-field transaction. Cache reserved bytes describe admission accounting. Linux process RSS is sampled from `/proc/self/status` when available. Other platforms and failed samples report RSS as unavailable. Its hard budget is reported as unconfigured. An absent resolver mode is explicitly unavailable.

The explicit-peer monitor samples the shared capacity domain once, including clones selected for other endpoints, protocols and private views. It reports active and queued work, waiters, single/multi-target flights, answer-cache charges and invalid-response cache limits, charges and retained expiry-order records. Both native and explicit-peer collection samples use nonblocking locks; a busy or poisoned collection is `None`, distinct from a measured zero, and prevents a quiescence claim. The monitor retains no encrypted socket pool. It is installed only with `--resource-report`, preserving ordinary counter output and ownership. Project-managed upstream budgets now report aggregate reservations, claimed owners, endpoint/global waiters and retirement work. The snapshot takes no registry lock when it is busy and does not prune, evict or alter connection reuse. Cloned views and canonical endpoint aliases share one capacity domain. A monitored idle or draining socket prevents a quiescence claim even after resolver work has completed. The monitor retains accounting state without retaining the pools. These are capacity counts, not physical socket counts: endpoint reservations can include callers waiting for aggregate capacity, and global and endpoint samples are separate. The report labels this scope `socket_scope=project_managed` and marks other upstream connections unavailable. Default Hickory pooling, unbudgeted transport paths and future application owners remain separate work.

## Verification and acceptance

The [implementation evidence](../evidence/material-improvements/README.md) records commands, observed results and failures. Candidate-only tests supply no new original-server observations. Intended extensions are pending entries in the compatibility register. Condition-level measurements and independent review remain open. The next production slice remains S07 after the required S05/S06 integrated review.
