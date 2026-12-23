# Public DoQ query bounds and deadline

For S05-FORWARD-005, the one-shot and pooled transport APIs check the caller’s DNS message and deadline before contacting the peer. The daemon normalizes outbound DNS IDs and sizes, so several API errors require a direct caller. The comparison below uses the Rust transport’s documented framing boundaries and observable errors. The project has no paired Technitium public API observation for these direct calls. The [daemon comparison](../../s05/DOQ-REUSE-AND-CACHE-PRESSURE.md) covers the original client and upstream DNS packets.

The probe linked the transport and Tokio libraries selected by each locked release build at `45d45388`. Each of nine inputs ran twice per API, on both feature configurations, with Rust 1.99.1 and the pinned instrumented nightly. All 144 independent processes produced the expected transport outcome. Each rejected call returned on its first poll. Its local UDP observer received zero datagrams during the following 50 ms. At both accepted size boundaries the observer received a datagram before the probe cancelled the exchange. These two controls establish that the call reached the peer. They stop before handshake completion or DNS delivery.

| Input | Observed outcome | Too short / too large / nonzero ID / expired |
| --- | --- | --- |
| Empty or 11-byte input | InvalidData, peer silent | T – – – |
| 12 bytes, ID zero, future deadline | Peer contacted | F F F F |
| 65,535 bytes, ID zero, future deadline | Peer contacted | F F F F |
| 65,536 bytes, ID zero | InvalidData, peer silent | F T – – |
| 12 bytes, only the low or high ID byte set | InvalidData, peer silent | F F T – |
| 12 bytes, nonzero ID and expired deadline | InvalidData, peer silent | F F T – |
| 12 bytes, ID zero and expired deadline | TimedOut, peer silent | F F F T |

Each of the 72 instrumented profiles contains one invocation of the mapped `check_query` function. Columns correspond to the three operands at line 123, columns 8, 28 and 61, and the deadline check at line 126, column 8. A dash means LLVM recorded zero evaluations. Comparing 11 with 12 bytes, and 65,535 with 65,536 bytes, isolates the length boundaries. The 12-byte cases isolate each ID-byte change and the deadline. The combined fault establishes that frame validation precedes deadline handling. These observations belong to the directly linked probe executables. The [release daemon ledger](../current/README.md) retains its own denominator and review status.

[MSRV default](msrv-default.json) · [MSRV DNSCrypt](msrv-dnscrypt.json) · [Instrumented default](llvm-default.json) · [Instrumented DNSCrypt](llvm-dnscrypt.json)

## Reproduction on Linux x86-64

Use the repository’s locked dependencies, OpenSSL, rootless user/network namespaces and the indicated Rust toolchains. The structural run uses the matching nightly LLVM tools. Give each invocation a new directory under ignored local storage. The collector saves the executable, certificate, raw profiles and report there. Only the normalized reports are committed.

```sh
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
mkdir -p .reference
for feature in default dnscrypt; do
    unshare -Urn python3 -B tools/decision-coverage/s03_doq_query_bounds.py \
        ".reference/bounds-msrv-$feature" --features "$feature"
    CARGO_TARGET_DIR="$PWD/.reference/bounds-instrumented-target" \
        unshare -Urn python3 -B tools/decision-coverage/s03_doq_query_bounds.py \
        ".reference/bounds-llvm-$feature" --features "$feature" --instrument
done
```

[Probe](../../../tools/decision-coverage/s03_doq_query_bounds.rs) · [Collector](../../../tools/decision-coverage/s03_doq_query_bounds.py) · [Offline verifier](../../../tools/reference/verify_doq_qualification.py)
