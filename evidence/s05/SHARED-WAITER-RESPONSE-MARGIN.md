# Shared waiter response margin

## Original observation

The synthetic `S05-SHARING-001` inputs set `client_timeout_ms` to 1,000 ms.
The pinned comparison records SERVFAIL with EDE 0 for the first caller and a
successful answer for the surviving caller. It does not record when EDE
completed, the original listener deadline, or whether the original listener
reserved time to write the response.

## Rust behavior

For eligible unsigned-A lookups on the configured forwarder path, Rust ends the
caller’s wait before the ingress deadline by the smaller of 250 ms and one
quarter of the remaining window. The listener keeps that time to encode and
write the `ClientWaitTimedOut` EDE. Shared work retains its independent
four-second worker deadline, so the first caller can receive EDE while another
caller continues to use the flight.

This changes response timing and remains a pending compatibility deviation
until the original timing gap is reviewed. It does not establish parity for the
original production deadline defaults.

## Reproduction and correction

Before the reserve, the process-level `S05-SHARING-001` test failed with
`client wait timeout lost EDE` when the listener and waiter used the same
three-second deadline. The listener reached its absolute deadline before the
resolver’s EDE could be written. After the reserve, the same test passed. The
five multi-target sharing regressions passed with an explicitly configured
three-second listener window, covering EDE, surviving answers, peer counts
and warm silence. Their retained original inputs declare a one-second client
window and 400 ms stagger. The candidate mixed-case schedule retains a
one-second stagger; the EDNS schedules use their frozen staggers. These
regressions check behavior and ordering, not equal timing with the original. The
one-second UDP/TCP admission schedule passed, along with the response-margin
two encrypted sharing tests, response-margin unit test, and seven
transport-counter tests.

Current-source commands:

```sh
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test process s05_sharing_001_daemon_udp_timeout_then_tcp_client_gets_shared_answer
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config s05_sharing_001
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test resolver_admission s05_admission_001
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test resolver_encrypted_sharing s05_sharing_001
python3 -B tools/run_workspace_tests.py -- -p tdnsd --bin tdnsd s05_sharing_001_shared_wait_reserves_reply_time_before_ingress_deadline
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test transport_counters
```

These focused regressions were run against the code and test tree committed at
`6cc283447127ea5260a43e8682a8f5dde43d3a25`.

The later full locked Rust 1.99.1 workspace run at reconciled merge
`c804cb28` passed using `python3 -B tools/run_workspace_tests.py --workspace
--no-fail-fast` (exit code 0). This supersedes the earlier local link failure
from insufficient free disk space. The Rust production source tree in the
merge is unchanged from the focused test revision.

## Review still required

Compare EDE completion timing against a fresh pinned-original observation with
an independently observed listener deadline. Review the 250 ms cap, short
window scaling, shared-worker lifetime, cancellation, and cleanup. Recheck if
the resolver deadline, forwarding worker deadline, or transport write deadline
changes. Q026 is reopened until that comparison and independent review finish.
