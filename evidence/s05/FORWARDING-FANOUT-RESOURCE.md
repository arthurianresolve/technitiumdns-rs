# S05-FORWARD-002: 64-target resource diagnostic

This is a current-candidate loopback resource diagnostic for `S05-MULTI-CAP`.
It does not set or approve the target ceiling, establish throughput or satisfy
the dedicated-host performance acceptance gate. The [pinned original](resolver-multi-cap-reference.json)
admitted 65 targets; the Rust daemon intentionally rejects 65 targets in one
active rule before readiness.

## Identity and method

- Candidate: local `dev` `ebf925e95a9ff1c0dd4cb6401bed8fa6515ef95d`;
  `origin/dev` `ceb61da3525b4fd688e66d8e60fa47946a991a62` at fetch.
- Binary: locked offline Rust 1.99.1 `--release` build, SHA-256
  `6fa2acb67b7b749bbf5d3edc89eb8dae6f9e9d4d8ec2e70a45329bfd71e7ff0c`.
  `Cargo.lock` SHA-256 `42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
- [Harness](../../tools/forwarding_fanout_probe.py) SHA-256
  `353e4f1212b61887a85f8ee9587db1a288f3c8bf1209cc2792701d88e193ff53`.
  The harness and evidence documents were uncommitted during the run; no Cargo
  or daemon source was dirty.
- Host: Linux 6.12.121+deb13-cloud-amd64, x86-64, eight logical CPUs;
  initial load averages 0.08, 0.54, 0.40. CPU governor and frequency were not
  recorded. No process affinity or isolated core was used.
- Workload: five fresh daemon processes per condition, order alternated by
  repetition. One active forwarding rule contained 1, 8 or 64 UDP loopback
  targets; one or four clients sent distinct uncached A questions. The peer
  observer held all replies for 250 ms, then sent synthetic `192.0.2.11` A,
  TTL 60. All client replies were checked for ID, question, RCODE and A data.
  The daemon used its default 64 active resolver permits, no configured
  recursive fallback and no warm-up. Peer sockets and harness memory are not
  included in the daemon's `/proc/PID/status` RSS.

The raw, per-process records are retained outside Git at
`.reference/forwarding-fanout-probe/record-exits-five-samples.json`. Earlier
diagnostic runs with older harness hashes are retained beside it and are not
combined with these results. Reproduce from a clean source checkout with:

```sh
git fetch origin dev plan
cargo +1.99.1 build --locked --offline --release -p tdnsd
python3 tools/forwarding_fanout_probe.py --samples 5 --hold-ms 250 \
  --out .reference/forwarding-fanout-probe/new-run.json
```

## Observed samples

`RSS increase` is each fresh process's RSS at the hold point minus its RSS
immediately after readiness. Values are descriptive five-sample medians and
ranges, not confidence intervals. Reply time includes the imposed 250 ms hold.

| Targets | Clients | Pre-reply peer queries per client, all five runs | RSS increase KiB, median (range) | Last client reply ms, median (range) |
| ---: | ---: | --- | ---: | ---: |
| 1 | 1 | `[1]` | 916 (848–1,104) | 254.17 (253.32–256.01) |
| 8 | 1 | `[8]` | 1,496 (1,368–1,624) | 254.01 (251.30–256.17) |
| 64 | 1 | `[64]` | 4,616 (4,616–4,760) | 254.09 (252.58–255.97) |
| 64 | 4 | `[64, 0, 0, 0]` | 6,852 (6,660–6,920) | 261.28 (258.86–261.47) |

All 20 process samples completed successfully and each daemon exited with
code 0. No client reply arrived before
peer release, and every client received a valid A answer after release. At 64
targets, one cold lookup occupied the default active-work permits during the
hold: the three other distinct clients had zero peer packets until permits
were released. This is measured queueing for this synthetic schedule, not a
claim that a 64-target rule always blocks other clients. The `/proc` CPU tick
counter was zero in most subsecond samples because of its coarse resolution;
CPU activity is **unmeasured**, not a measured zero.

## Disposition

The static per-rule guard limits the number of tasks spawned by one lookup,
but it does not reserve a fair share of the 64 active permits for other
clients. The five-sample RSS spread and forced-hold reply times do not justify
raising or lowering 64. `S05-MULTI-CAP` remains a pending reviewed deviation.
Capacity policy needs a declared workload and acceptance margin on a
dedicated host, including simultaneous unrelated lookups, memory and CPU
under sustained load, overload loss and recovery, and a reviewer decision.
The existing 65-rule/one-target control continues to show there is no global
64-rule cap.

Functional checks at this candidate: nine `s05_forward_002` daemon tests and
the pre-readiness rejection test passed under locked offline Rust 1.99.1.
