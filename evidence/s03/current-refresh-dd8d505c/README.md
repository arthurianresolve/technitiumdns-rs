# S03 current refresh at `dd8d505c`

This cohort binds the default-feature Linux x86-64 instrumented daemon to
source commit `dd8d505c45beb6dc1c51d074d8fa50a3df6a0bab` and SHA-256
`50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5`. The
paired ordinary daemon is SHA-256
`2b8865bc63faabd18b88c3da642fab77758bdeeca675c6339439012d65bb1421`.

The compiled inventory contains 3,694 condition occurrences in 900 branch
functions and 2,790 source spans. It has zero unresolved LLVM file records,
six ambiguous mapping functions and 127 counterless functions. The inventory
and mapping disposition checkers reconstruct the recorded build and ELF map;
15 inventory and 13 mapping rejection controls pass. None of these totals
defines a release critical denominator.

| Evidence | Fresh observations | Result |
| --- | ---: | --- |
| [Multi-interface UDP](multi-interface-udp.json) | Two repeated dual-interface runs | Destination and reply identity checks pass. |
| [UDP destination](udp-destination.json) | Two instrumented cases and their controls | Two source and send candidates remain uncredited. |
| [CLI admission](client-admission-cli.json) | 20 processes; 10 retained profiles | Four candidate pairs and 26 rejection controls pass. |
| [Listener socket matching](listener-socket.json) | 24 processes; 12 retained profiles | Four candidate pairs, 26 rejection controls and all wire reconstructions pass. |
| [HTTP physical counters](http-physical.json) | 72 processes; 36 retained profiles | Three candidate pairs and 12 rejection controls pass. The streaming oversize true outcome remains open. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight processes; four retained profiles | Physical record 5259 is attributed to the exercised family branch; record 5977 is zero only in these observations. |
| [Resource quiescence copies](quiescence-copies.json) | 48 processes; 24 retained profiles | Explicit and native idle paths map separately to records 15107 and 18284. No predicate pair is claimed. |

Each report remains candidate evidence pending independent source, observer and
mapping review. This refresh grants no accepted pair credit, does not exclude
unobserved conditions, and leaves release denominator and coverage percentage
unset. The six-scope release mapping, full source classification and complete
critical decision coverage remain open.

The raw profiles and process logs stay under ignored `.reference/` storage.
Run the normalized cohort checks from the repository root:

```sh
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  evidence/s03/current-refresh-dd8d505c/inventory.json.gz --controls
python3 -B tools/reference/s03_mapping_dispositions.py
python3 -B tools/reference/verify_s03_client_admission_cli.py \
  evidence/s03/current-refresh-dd8d505c/client-admission-cli.json
python3 -B tools/reference/verify_s03_listener_socket.py \
  evidence/s03/current-refresh-dd8d505c/listener-socket.json
python3 -B tools/reference/verify_s03_http_physical.py
python3 -B tools/reference/ecs_maximum_copies.py --verify \
  evidence/s03/current-refresh-dd8d505c/ecs-maximum-copies.json
python3 -B tools/reference/verify_quiescence_copies.py --report \
  evidence/s03/current-refresh-dd8d505c/quiescence-copies.json \
  --cohort evidence/s03/current-refresh-dd8d505c
python3 -B tools/transport/multi_interface_udp.py verify \
  evidence/s03/current-refresh-dd8d505c/multi-interface-udp.json
```

## Current six-scope release mapping

[`release-scope-mapping.json`](release-scope-mapping.json) relocates the
legacy six-scope function anchors onto source in this cohort's `dd8d505c`
inventory. It binds the current instrumented executable, startup profile,
compressed inventory, legacy map and mapper digests. The historical line map
remains an input for candidate relocation, not a current release result.

| Scope | Candidate compiled spans | Branch occurrences | Candidate source decision facts |
| --- | ---: | ---: | ---: |
| S03-RECURSE | 121 | 189 | 79 |
| S03-UDP | 167 | 323 | 132 |
| S03-UDP-DEST | 22 | 32 | 12 |
| S03-EGRESS | 593 | 881 | 400 |
| S03-EARLY | 197 | 356 | 169 |
| S03-TLS-POLICY | 206 | 210 | 158 |

These are overlapping candidate memberships, not a critical denominator.
The map includes 896 unique S03 candidate spans across 1,306 scope memberships
and 349 distinct symbols; 53 candidate symbols have no linked counter record.
Thirty current source files have proposed S03 ownership, while 58 files remain
proposed as shared between S03 and S05 with their scope assignment open. The
mapper records 64 single-scope function-owner proposals plus 19 candidate
memberships across 15 shared functions, in addition to legacy anchors and
file-owner proposals. Shared functions retain candidate spans in the S03
scopes named in the report while their primary ownership across S03 and S05
remains open.
File-level proposals are deliberately broad and can include unrelated
decisions within a file. Three candidate helper relocations and two duplicate
`udp_destination` function names for cfg-specific implementations remain
unreviewed. The map accounts for all 2,790 compiled source spans in the release
inventory. It has 283 explicit other-slice candidate spans across 62 functions
and 452 scope memberships. A further 1,027 sites in the shared S03/S05 files
await function-level owner review. The selected S03 review set covers 2,206
sites across 91 files. The remaining 584 sites in 131 files are outside those
paths: 571 are in files marked owner-review-required and 13 are in S04 feed
files. They remain visible and are not excluded from S03. Nineteen transport
files also have compiled functions without a current function anchor.

The release-wide source-site crosswalk links all 2,790 spans to source-fact
candidates. Of these, 1,347 have an exact condition-fact span, 827 have an
exact decision-fact span, 1,442 have only enclosing or nested condition-fact
candidates, and 60 have multiple exact condition-fact matches. One site has
only a macro source fact. Each site also carries compact syntax-context kind
summaries for surrounding facts that do not directly identify its source
control site. These links do not establish condition-to-branch identity or
critical ownership.
Shared-file records report source review facts and source decision facts
separately. The startup-only profile supplies no case outcomes or pairs. Full
source classification, exact condition-to-occurrence review, pair evidence
and the release denominator remain open. Accepted pair credit is zero and the
coverage percentage is unset.

Replay the candidate map from the retained executable and profile and run its
sixteen rejection controls:

```sh
python3 -B tools/decision-coverage/s03_current_release_scopes.py \
  --binary .reference/s03-current-coverage-dd8d505c/target/release/tdnsd \
  --profile .reference/s03-current-coverage-dd8d505c/inventory.profdata \
  --inventory evidence/s03/current-refresh-dd8d505c/inventory.json.gz \
  --output evidence/s03/current-refresh-dd8d505c/release-scope-mapping.json \
  --verify --controls
```
