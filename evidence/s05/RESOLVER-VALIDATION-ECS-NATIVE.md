# S05-ECS-001: signed ECS daemon replay

Status: paired original and two source-bound Rust daemon captures independently
reviewed at commit `6a8cc8c`. Q043 and S05 remain open for the wider ECS
matrix, individual compatibility adjudication and current integrated acceptance.

The [current stock/observer replay](udp-checked-ecs-cache/README.md) repeats the exact six-query UDP schedule, independently verifies the signatures and records the three cache partitions directly. Its metadata closes that schedule’s direct-state gap; load impact and wider integration remain open.

The [12-position route comparison](checked-ecs-routes/README.md) extends the same
CD/checked schedule to UDP/TCP/DoT/DoH2 default, conditional and named routes
in both ECS families, with original parent controls and direct cache state.
These earlier captures are historical observations. Current-source acceptance requires
a fresh candidate capture and review against the pinned reference.

The [frozen synthetic inputs](resolver-validation-ecs-inputs.json) and
[original reference](resolver-validation-ecs-reference.json) contain two
scenarios: a valid Ed25519-signed ECS leaf and the same leaf with an altered
signature. Each sends four CD queries across two `/24` subnets and two checked
queries in the first subnet. The original capture uses four independent .NET
processes and pinned assembly hashes. Its independent cryptographic comparator
verified the valid and altered signatures and rejected eleven controls.

At source commit `6a8cc8c305c42cab49d9b1e4d829ca470e9b176e`,
[candidate A](resolver-validation-ecs-native-candidate-a.json) and
[candidate B](resolver-validation-ecs-native-candidate-b.json) ran the frozen
questions through ten distinct Rust test, daemon and controlled-peer
processes in two loopback-only namespaces. Both used Rust 1.99.1 and separate
synthetic trust anchors. The
[comparison](resolver-validation-ecs-native-comparison.json) checks exact
input and original hashes, recorded source and binary digests, peer packet
sequence and ECS scope, client flags, answers and RRSIG linkage. It independently
verified six valid client signatures in the signed scenario, four invalid CD
signatures in the altered scenario, and no signature in the two checked
SERVFAIL replies. The two typed runs agree; ten targeted mutations were
rejected. An independent reviewer reran the comparator and found identical
public report hashes and no evidence-integrity defect.

| Observation | Original | Rust candidate |
|---|---|---|
| Valid signed CD replies | A + RRSIG, AD=1 | A + RRSIG, AD=0 |
| Valid signed checked replies | A + RRSIG, AD=1 | A + RRSIG, AD=1 |
| Altered CD replies | A + invalid RRSIG, AD=0 | A + invalid RRSIG, AD=0 |
| Altered checked replies | SERVFAIL, AD=0, no answer | SERVFAIL, AD=0, no answer |
| Cumulative peer requests, each scenario | `[8,8,9,9,9,9]` | `[1,1,2,2,10,10]` |

The comparator records **25 individual field differences**: 12 cumulative
peer counts, five EDE fields, four AD fields and four cold client ECS echoes.
On cold CD replies, the original reports the capped source `/24` and canonical
network address; Rust preserves the client's source `/32` and address while
reporting the same upstream scope `/24`. The original sets AD on valid CD
replies, while Rust leaves it clear when validation was skipped, consistent
with the validated-data meaning of AD in
[RFC 4035 §3.2.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.3). The EDE
differences include the original's invalid-signature diagnostic on CD replies,
which Rust does not emit for unchecked data, and Rust's EDE 0 on the first
valid checked reply. None changes the measured A or SERVFAIL result. AD and
diagnostic differences need independent compatibility decisions; the packet
evidence alone does not approve them. The later linked stock/observer matrices
close this schedule's direct-state gap. Signed alias/terminal denial has
[separate evidence](PQ-DNSSEC-POWERDNS-RECURSOR.md); its remaining proof/policy
obligations and load qualification remain open.

The public A/B SHA-256 values are
`e93bde7d0b39feb41c430258bc622ebc85540594545aff98a0fed1451f2a13f6`
and `11e1ec6ae6a20519b2238b79bc073ef9618f017a49d4494a4cf899403d844f18`;
the comparison SHA-256 is
`ce24d4dd13c3fefa50833f6434444df7d72dc4d3e82d4be266280192ecb23306`.
Ignored raw captures are retained at
`.reference/q043-native-signed-runs/run-651971-1797630751250651381/` and
`run-653005-1797630762995401994/`. The first attempt omitted the
`tdns-resolver/fixture-roots` specialist feature and failed before daemon
readiness because the fixture key was rejected; that raw failure remains at
`run-650894-1797630720783461002/`. It contributes no passing result.

Reproduce the original and its pinned peer using the
[signed ECS capture instructions](../../tools/reference/README.md#signed-ecs-reference-capture).
Then, from the repository root, set `TDNS_SIGNED_PEER_BIN` to the captured
peer executable whose SHA-256 is
`163ed1d65e2d2b67f3743315921261f59f612ab5d05bbd938b5620aaf1b93b87`,
and run the following command twice in independent processes:

```sh
export TDNS_SIGNED_PEER_BIN="$PWD/.reference/resolver-validation-ecs-runs/run.EsAhjP/peer-target/debug/tdns-resolver-spike"
TDNS_OUTER_NETNS="$(readlink /proc/self/ns/net)" \
  unshare --user --map-root-user --net -- sh -c \
  'ip link set lo up && exec cargo +1.99.1 test --locked --offline \
    -p tdnsd --features tdns-resolver/fixture-roots \
    --test resolver_ecs_validation -- --ignored --nocapture'
```

For this reviewed run the peer was
`.reference/resolver-validation-ecs-runs/run.EsAhjP/peer-target/debug/tdns-resolver-spike`.
For a fresh reproduction, replace that ignored run directory with the one
printed by the reference capture and confirm the same peer SHA-256.
The comparator command was:

```sh
.reference/ecs-crypto-venv/bin/python -B tools/reference/compare_native_validation_ecs.py \
  .reference/q043-native-signed-runs/run-651971-1797630751250651381 \
  .reference/q043-native-signed-runs/run-653005-1797630762995401994 \
  --output-dir .reference/q043-native-signed-runs/normalized-6a8cc8c
```

The exact run used `git fetch origin dev` and checked HEAD and origin/dev
before each test and comparison. Production Rust builds and offline evidence
replay require no .NET runtime or development trust-anchor feature.

The [signed IPv4 DoH replay](RESOLVER-DOT-ECS-CANDIDATE.md#signed-ipv4-ecs-over-http2)
repeated the six-client valid and altered-signature schedules over authenticated HTTP/2.
