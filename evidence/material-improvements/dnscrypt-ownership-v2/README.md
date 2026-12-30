# DNSCrypt payload and listener ownership

`S01-RESOURCE-DNSCRYPT-LIFECYCLE` / Q046 now has two independent daemon
observations at `d032896c944222c2e9fb08ea603b5e0da106cf1c`. Both use Rust
1.99.1, locked offline dependencies, the `dnscrypt` feature and the unoptimized
test profile with debug information and incremental compilation disabled.
The daemon and observer targets were physically recompiled after cleaning the
daemon package; [build.json](build.json) preserves their actual identities.
No instrumentation was added to the daemon.

The [manifest](manifest.json) freezes the normalized reports, build record,
private controller and raw-log hashes. Daemon PIDs are 1594365 and 1594454;
observer PIDs are 1594355 and 1594450. Each capture used a separate namespace
containing only loopback, and the first namespace remained alive until the
second capture completed. Both used synthetic certificates and a controlled
UDP peer. Raw logs, executable images and temporary key material remain outside
Git. Temporary bundles are removed by the regression's cleanup guard.

## Independent model and observations

The [regression](../../../crates/tdnsd/tests/dnscrypt_resources.rs), committed
at `f743a539` before these captures, defines the lifecycle counts and payload
algebra. The offline verifier checks that same model without building the
daemon or using an original server. Compiler-dependent inline sizes are
observations; neither report is used to generate expected replies.

| Checkpoint | Active replies | Certificates | Cached shared keys | Replay nonces |
|---|---:|---:|---:|---:|
| Initial | 0 | 1 | 0 | 0 |
| First query held upstream | 1 | 1 | 1 | 1 |
| Certificate replaced while reply is held | 1 | 2 | 0 | 1 |
| Old reply completed | 0 | 1 | 0 | 1 |
| Query using the new certificate held | 1 | 1 | 1 | 2 |
| New reply completed | 0 | 1 | 1 | 2 |
| Shutdown | 0 | 0 | 0 | 0 |

Both captures measured 224 logical bytes per retained certificate entry.
One cached shared key used 188 payload bytes. During rotation, its cache entry
was removed while the active reply retained 48 bytes; completing that reply
released them. The 140-byte difference consists of two 66-byte peer indexes
and an eight-byte `Arc` handle. Replay payload was 156 bytes per entry, counting
the peer and 12-byte nonce in both set and FIFO. Shutdown released every
reported payload. These are logical inline counts, excluding allocator metadata,
spare capacity, `Arc` allocation headers and request/response buffers.

At all six running checkpoints, intersecting `/proc/PID/fd` socket inodes with
the announced endpoint in `/proc/PID/net/tcp` and `udp` attributed one TCP
listener and one UDP listener to the daemon. This supplies **24 socket
observations** across the pair, separate from the DNSCrypt server component's
correct zero socket count. After each daemon exited successfully, both sockets
could be rebound at the same endpoint. Both encrypted replies matched their
requested IDs, questions, response code, zero TTL and synthetic answer; the peer
observed exactly two requests per daemon and no retry in the final quiet window.

## Requalification and limits

The [previous pair at f61434e2](../dnscrypt-ownership-f61434e2/README.md) was
reopened by ordered multi-peer persistence in `04141201`. Its JSON artifacts
remain unchanged. The new physical build and two new namespace executions
above use the merged source `d032896c`. The DNSCrypt source, observer model and
original-counterpart gap retain their prior meaning.


The [earlier pair](../dnscrypt-ownership-f743a539/manifest.json) passed before
the incoming MI-039 persistent-cache change. Its original artifacts remain
unchanged. The default verifier refuses that pair against the changed runtime;
`--archive` validates only its recorded scope. A fresh physical build and two
fresh executions produced the current pair above.

The first development build failed on test-only SHA formatting; its log is
retained privately. The corrected regression and focused Clippy check passed.
No pre-`97b09ef5` DNSCrypt-enabled execution of this new schedule was retained;
that is a reproduction gap, not a measured prior failure. Original DNSCrypt
resource-counter counterparts are also **not measured**. This pair establishes
candidate behavior only.

Scope is Linux, IPv4 loopback, UDP encrypted queries and certificate replacement.
It does not establish TCP request pressure, capacity eviction, full heap or
buffer residency, QUIC ownership, performance, structural coverage, independent
review or S01 acceptance. The separate default configured-route Q046 comparison
now passes on the [fresh configured-route pair](../q046-configured-d032896c/README.md); the two scopes retain separate assertions and original-counterpart status. Q046 remains open.

```sh
python3 -B tools/reference/verify_dnscrypt_resources.py
python3 -B -m unittest discover -s tools/reference -p 'test_dnscrypt_resources.py'
python3 -B tools/reference/verify_dnscrypt_resources.py \
  --folder evidence/material-improvements/dnscrypt-ownership-f743a539 --archive
```

The `q046-dnscrypt-ownership` campaign and optional DNSCrypt CI job run the
strict current verifier. Its frozen-manifest guard rejects rewritten reports
even when their file hashes are recomputed. Rejection tests cover missing and
unavailable measurements, false zeros, listener attribution, reply and shutdown
leaks, index accounting, incomplete schedules and reused process/namespace IDs.
