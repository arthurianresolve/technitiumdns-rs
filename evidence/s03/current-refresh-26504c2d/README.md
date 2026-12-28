# Current S03 source and transport refresh

This inventory and the scoped transport reports use the default-feature Linux
x86-64 candidate at `26504c2d3c0c852b87a98d08db473a23f0f8100a`. The optional
instrumented daemon is bound to SHA-256
`ccc7547cde8479510d3dd93613aed7d47a75113501f56f0f9715e8783084694b`; the
ordinary MSRV daemon is bound by `multi-interface-udp.json`. This refresh
supersedes neither historical S03 review nor its accepted scope.

The compiled inventory contains 3,335 condition occurrences in 818 branch
functions and 2,541 source spans. It has zero unresolved LLVM file records,
six ambiguous mapping functions, 126 counterless functions, and no accepted
pair or release denominator. The mapping supplement retains all six duplicate
mapping names, explains their six zero-counter placeholders, and records the
physical copies separately. Four symbols have two physical counter blocks;
two have one. None of these inventory or mapping counts receives MC/DC credit.

The inventory was rebuilt from the recorded nightly with condition
instrumentation. The raw retained build, profile, ELF mapping, compiler export,
source inventory, dep-info and named-fold reconstruction agree. All 15
inventory rejection controls and all 13 mapping-disposition rejection
controls pass. This is reproducibility with the recorded collector and tools;
independent source, tool, mapping and observer review remains open.

| Campaign | Candidate observations | Status |
|---|---:|---|
| [Multi-interface UDP](multi-interface-udp.json) | Two independent runs; 16 replies per run across IPv4 and scoped IPv6 client links | Application, source endpoint, counters, shutdown and rebind controls pass. Independent review remains open. |
| [CLI admission](client-admission-cli.json) | 20 fresh processes across two repeats, instrumented and ordinary | Four proposed unique-cause pairs and 26 rejection controls pass; 10 retained profiles reconstruct to LLVM. Pairs remain uncredited pending source-proof review. |
| [Listener socket matching](listener-socket.json) | 24 fresh processes across two repeats, instrumented and ordinary | Four proposed pairs and 26 rejection controls pass; 12 retained profiles and all 24 application/wire observations reconstruct. Pairs remain uncredited pending independent review. |
| [DoH physical counters](http-physical.json) | 72 fresh processes across HTTP/2 and HTTP/3, two repeats and both build roles | Three proposed pairs and 12 rejection controls pass; 36 retained raw profiles reconstruct to LLVM. The streaming oversize true outcome remains open. Pairs remain uncredited pending independent review. |
| [Resource quiescence copies](quiescence-copies.json) | 48 fresh processes across native, explicit and unconfigured modes, both report settings and two run orders | All 24 instrumented profiles attribute the two physical copies separately. No predicate pair or complete-coverage claim is made; independent review remains open. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight fresh processes across IPv4/IPv6 ECS inputs, two repeats and both build roles | Four profiles execute physical record 4888 twice with the expected family branch and record 5591 stays zero in these profiles. This zero is limited to these cases; there is no global exclusion or accepted pair. |

All ordinary/instrumented comparisons in these campaigns use the exact
candidate and ordinary executable identities recorded in the reports. The
reports preserve missing observations as missing; no count is inferred from a
zero or transferred between duplicated blocks. The CLI, listener, HTTP,
quiescence and ECS results are candidate observations only. They do not update the
release critical denominator or establish S03 acceptance.

The [MI-006 UDP boundary replay](../udp-boundaries/README.md) is a separate
functional compatibility result. This refresh adds no signed-response or
zone-transfer evidence; Q021's S07 follow-up remains open. The two MI-006
compatibility decisions also remain pending independent review.

## Reproduction checks

The inventory, raw mapping, and scoped report checkers can be rerun against
the retained files. Raw-profile reconstruction requires the retained build
directory used to produce this refresh.

```sh
dir=evidence/s03/current-refresh-26504c2d
work=/path/to/retained/technitium-s03-capture-26504c2d
ecs_work=/path/to/retained/ecs-maximum-copies-26504c2d
python3 -B tools/reference/verify_s03_refresh_inventory.py "$dir/inventory.json.gz" --work "$work" --controls
python3 -B tools/reference/s03_mapping_dispositions.py --work "$work"
python3 -B tools/reference/verify_s03_client_admission_cli.py "$dir/client-admission-cli.json"
python3 -B tools/reference/verify_s03_listener_socket.py
python3 -B tools/reference/verify_s03_http_physical.py
python3 -B tools/reference/verify_quiescence_copies.py
python3 -B tools/reference/ecs_maximum_copies.py --verify "$dir/ecs-maximum-copies.json" "$ecs_work"
python3 -B tools/transport/multi_interface_udp.py verify "$dir/multi-interface-udp.json"
```

The isolated HTTP capture used `h2==4.3.0` and `aioquic==1.3.0`. Keep the
optional `rust-MCDC` workflow separate; passing these controls does not accept
candidate pairs or supply an independent review.
