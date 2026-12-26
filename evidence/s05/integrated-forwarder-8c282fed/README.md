# Forwarder and cache replay after DNSSEC denial corrections

The [build record](build.json) binds the Rust 1.99.1 runtime at `8c282fed`.
The [previous replay](../integrated-forwarder-9a58c9bb/README.md) remains
digest-pinned. Its default release, signed, validation-peer and observer
executables have been rebuilt. Both signed runs and the encrypted ECS matrix
used byte-identical stock fixture-root daemons. The two observer executables
were distinct from each other and all stock roles.

| Scope | Results |
| --- | --- |
| [Explicit A](run-a.json) and [B](run-b.json) | Four alternating FIFO/SIEVE pairs and two backoff schedules per pass matched the earlier functional observations. Each pressure phase had 1,024 unique fills and 736 versus zero hot refetches. Backoff saved one repeat send. |
| Release tests | The compiled list and passing list contain the previous 56 tests plus the S05-FORWARD-002 adaptive configuration regression. All 57 ran in one isolated namespace with one test thread. |
| [Signed A](integrated-a.json) and [B](integrated-b.json) | Each matched all 109 ordered results against the archived schedule and checked 47 local authority controls. The 32 signature differences per pass remain pending. |
| [Scoped TTL-zero denials](comparison.json) and [publication state](cache.json) | Two stock and two observer daemons covered NXDOMAIN and NODATA. Sixteen publications confirmed removal of the covering entry and retention of the disjoint entry. |
| Signed ECS | The six DoT and DoH/2 overlap, exact and zero-cap schedules produced 512 replies and 256 observed selections in 64 daemons. |

The [admission replay](../admission-cache-8c282fed/report.json) shared the
fixture-root stock build. Eight fresh daemons produced 48 client replies
and 24 observed snapshots. The [cache-state replay](../cache-state-d08ea0f9/report.json)
used the same stock executable with a separate observer. All 13 schedules
completed in 52 trials with 72 daemons and 108 snapshots. Both reports were
reconstructed from retained local artifacts and checked against the pinned
fixtures.

## Timing and reproduction

An initial two-worker cache run at `8c282fed` failed the changed-CNAME
schedule in all four roles and repetitions. The client received stale
`192.0.2.16` at TTL 30 instead of the zero-TTL CNAME and target A.
An isolated diagnostic and a complete serial rerun passed. The cause of
the earlier timing difference remains unconfirmed. At `d08ea0f9` the
collector defaults to one worker, checks its producer before launching
trials and creates the CNAME output directory on a fresh checkout. A new
complete serial replay passed with the original 200 ms stale wait and
450 ms held-peer delay. All four changed-CNAME trials returned the expected
zero-TTL chain followed by fresh `192.0.2.99`. This is functional evidence
only. Concurrent timing stability and representative load remain open.

Follow the [capture procedures](../integrated-forwarder-9a58c9bb/README.md#reproduction)
in separate clean targets. Keep the executable from the release build before
building the tests. Record the test executable's `--list` output and compare
it with the complete passing list. Use `native_stock_build.py` to freeze the
fixture-root parent and the `--prepare`, `--collect` and `--build-report`
modes of `admission_cache_refresh.py` and `cache_state_refresh.py`.
Run each cache verifier with `--work` and `--report` for raw reconstruction.
Keep raw files in ignored storage.

Run the following offline checks from the repository root.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
python3 -B tools/reference/verify_admission_cache_refresh.py
python3 -B tools/reference/verify_cache_state_refresh.py
PYTHONPATH=tools/reference python3 -B -m unittest test_integrated_forwarder test_forwarder_trials_refresh test_admission_cache_refresh test_cache_state_refresh
```

These checks do not approve deviations, qualify S05 MC/DC, establish a
performance improvement or accept S05.
