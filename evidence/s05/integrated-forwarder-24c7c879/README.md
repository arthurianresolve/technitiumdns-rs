# Integrated qualification of the material-improvement candidate

The [build record](build.json) binds the runtime at
`be870233f0c49f37c09d1d06eb7d625d1937430c`, capture and validation-peer inputs at
`24c7c8795b5568036b298b8f58b51e9795110249`, and the actual compiler streams and
executables. The merge at `875966b3` changed none of those measured runtime or
capture inputs. The verifier checks the complete runtime snapshot, every input
against its committed producer and current bytes, and the standalone peer tree.
The [previous qualification](../integrated-forwarder-9a58c9bb/README.md) and its
group digest remain separately checked and unchanged.

| Scope | Observed result |
|---|---|
| Explicit FIFO/SIEVE and backoff | Both repetitions match every frozen functional outcome. Host timings and RSS remain observations without a performance qualification claim. |
| Signed authority integration | Two repetitions each use 47 daemons and match all 109 ordered frozen results, including peer work and authority controls. |
| Signed encrypted ECS | 64 daemons across DoT/DoH, IPv4/IPv6, overlap/exact/zero-cap schedules and two views produce 512 replies and 256 observed cache selections. |
| Zero-TTL denials | Two stock and two observer daemons verify 16 cache publications against the exported candidate records and frozen reference expectations. Existing compatibility differences remain visible. |
| Release forwarding tests | All 57 compiled tests pass, preserving every original 56 test name. The adaptive forwarding regression is included. |

All 12 project/vendor targets were freshly compiled for each applicable build
role. The peer inventory includes the actual validation-feature build, with no
reused project artifact. Five required executable identities are distinct. The
release test build replaces its normal daemon executable; its digest is recorded
separately from the copied release image used by the captures. The 162 integrated
authority, ECS and denial daemon process identities are unique across schedules.

An initial peer build enumeration omitted the validation feature. It was excluded,
all 12 validation-feature project packages were cleaned and rebuilt, and both
authority runs were repeated. The clean peer image reproduced the previous hash.
Initial cache-observer pilots bound private stock-report hashes; the observers
were rerun against the sanitized exported stock records before qualification.
Raw pilots, compiler logs, packets and executables remain outside Git.

Reproduce using the [previous procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
and the retained [signed ECS build helper](../../../tools/reference/capture_signed_ecs_builds.py).
Use Rust 1.99.1 with locked builds and isolated loopback namespaces. Development
peers use dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0. Frozen expected
observations remain independent of Rust output.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
PYTHONPATH=tools/reference python3 -B -m unittest test_integrated_forwarder test_forwarder_trials_refresh test_forwarder_input_inventory test_s05_gap_evidence test_signed_ecs_overlap
```

The focused verifier and its rejection tests pass. Independent compatibility decisions,
S05/S06 integrated acceptance and current structural coverage remain open. No
later slice is accepted by these results. The full evidence verifier proceeds
past this group and requires fresh S03 and other source-bound campaigns.
