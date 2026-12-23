# S03 and S05 release observations for scoped DoQ and cache pressure

**Current-source limitation:** the condition mappings and release results below
retain their recorded sources. The [DoQ view replay](../s05/doq-views-lifecycle/README.md)
refreshes only its seven-step default/reuse socket scope after the lifecycle
changes. It supplies no replacement for release mappings, one-slot capacity,
cancellation or structural coverage.

The default and DNSCrypt-enabled Linux x86-64 daemons each ran 24 synthetic cases twice. The pinned project measurement toolchain was nightly-2026-11-09 in the optimized release profile, using LLVM condition coverage. The ordinary Rust 1.99.1 release binaries repeated all 24 cases twice per feature configuration. The regular and instrumented executables agreed on DNS outcomes, stream counts and observed peer work. An uninstrumented Rust 1.99.1 release daemon served as the peer for the admission, slot and cache trials. The separate stream peer used aioquic 1.3.0 with ephemeral loopback credentials. The upstream and client wire fixtures came from two pinned Technitium processes. [MSRV replays](../s15/doq-cache-qualification/msrv-replays.json) · [Original wire observations](../s05/resolver-doq-views-reference.json)

The default measurement used runtime revision `b83dc4c1` and the DNSCrypt build used `e7c102b9`. Both have the same committed runtime sources. Each report identifies the executable and compiler, Git source objects, driver hashes, raw profile hashes and full compiled function names. The collector rejected a coordinate duplicated within one function and required identical selected counts across independent process runs. Separate compiled copies of an async or generic function retain separate entries. [Default report](doq-cache-default-b83dc4c.json) · [DNSCrypt report](doq-cache-dnscrypt-e7c102b.json)

## Cases and comparisons

| Decision or path | Stimulus and observation |
| --- | --- |
| CLI forwarding guard | `bare` started, `missing-config` exited 2 before readiness, and `doq-single` started with reuse and a forwarding configuration. A duplicate switch also exited 2. The two mapped operands on main.rs line 292 show the skipped second operand when reuse is off. |
| Resolver selection and slot lookup | `doq-default` and `doq-pooled` used the same two cold questions. The mapped resolver branch at lib.rs line 1939 changed direction. The second pooled lookup found the existing slot. After 60.2 seconds it missed. The 17-group case took the full-pool eviction branch exactly once. |
| Connection liveness | The second pooled lookup evaluated a live retained connection. Closing and rebinding the peer at the same address produced the opposite liveness outcome and both original queries completed. |
| Stream credit before a write | The peer advertised no bidirectional stream credit on its first connection. Two distinct questions waited and the peer closed that connection. The fresh-acquisition caller received SERVFAIL. The reuse caller acquired a replacement, wrote once and received the pinned reply. The peer saw zero DNS requests on the first connection and one on the replacement. Both directions of the retry guard at doq_client.rs line 200 were observed. |
| Peer closure after a write | The peer read the full request, then closed. The client received SERVFAIL and the peer saw one connection and one DNS request over the observation window. |
| DoQ response validation | Starting from a valid original peer response, separate cases shortened the two-byte prefix, mismatched the declared size, sent an eleven-byte DNS payload, or changed the DNS ID. Each returned a correlated SERVFAIL without a second send. The prefix, length, minimum payload and ID occurrences are distinct in each report. |
| Native hard bounds | The same two publications at a two-entry, one-entry or 2,048-byte limit exercised distinct conditions in the eviction loop. Holding the entry limit at two and changing an earlier TTL from 60 to 1 changed the ordered-suffix decision. Waiting for expiry changed the victim selected. |
| Multiple victims | In a 3,800-byte cache, three short names followed by one long name required two removals. The byte-pressure operand was true twice. The remaining-candidate operand at pool.rs line 283 was true once and false once. The second removal used FIFO. |
| Upstream admission | An initial 17-view run once received SERVFAIL at the 17th cold lookup against a peer with a 16-connection per-IP limit. A repeat succeeded. The eviction case now provisions 32 peer slots to isolate the client's 16th/17th boundary. A separate one-slot peer reliably refused a second view, preserved the existing view's ability to answer and accepted the other view after peer restart. The refusal produced no upstream DNS query. An operator enabling reuse should budget peer connection slots for distinct active views and allow for connections still closing. |

Each build exported 44 branch records at the selected coordinates. Twenty-eight recorded an evaluation. Twenty-one recorded both directions. Counts are per compiled occurrence. Comparison of two observed directions alone grants no release MC/DC percentage. The scoped records leave the following limitations visible.

- The pool expiry closure and the stream-open match lack separate branch records at the specified lines. The map also lacks a branch for `enabled.then(...)`. The `find` pattern result has a record, while operand evaluation inside its inlined iterator and derived key equality requires further attribution.
- All daemon queries passed the already-normalized request-length and DNS-ID guards and arrived before their entry deadline. All explicit DoQ routes carried the corresponding trust variant, every removal found a queued key and the synthetic native A answers were stale-eligible. Each of these branches had only one observed direction.
- Sixteen emitted records belong to compiled copies that none of these cases entered. The release-wide S03 and S05 inventories, skipped-operand proofs, independent review and any risk decisions remain governed by the [decision coverage protocol](../../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md).

The [default-build S03 ledger](current/README.md) records 265 paired and 125 open compiled
branch instances across its six scopes. Its [DoQ cases](current/doq.json) cover session
lookup, liveness and framing on that executable. The [pressure trials](current/pressure.json)
and [single-caller control](current/cold.json) remeasured stream credit, slot expiry
and capacity on the ledger executable. The two builds above also cover peer
admission and mixed cache pressure. Each executable retains its own counts and
pair evidence.

A [direct transport API comparison](doq-query-bounds/README.md) covers the invalid-length, nonzero-ID and expired-deadline guards that daemon inputs bypass. Every rejected call returned on its first poll and the peer stayed silent. Both legal size boundaries reached the peer. The companion profiles identify the library occurrence in each separately linked probe.

## Reproduction

Build the ordinary daemon with Rust 1.99.1 and the selected feature set. For the structural run, use a separate target directory and the compiler and flags in the report. Keep each release executable for its corresponding pair. The capture requires the optional development interpreter with aioquic 1.3.0, OpenSSL and a fresh rootless network namespace per repetition. The export uses the nightly toolchain's llvm-tools. Raw profiles and temporary certificates belong in ignored local storage.

```sh
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
for pass in a b; do
    unshare -Urn /path/to/dev-python -B tools/decision-coverage/doq_cache_trials.py \
        /path/to/instrumented/tdnsd /path/to/ordinary/peer/tdnsd ".reference/doq-${pass}"
done
python3 -B tools/decision-coverage/doq_cache_report.py --features default \
    --build-commit "$build_commit" /path/to/instrumented/tdnsd .reference/doq-a .reference/doq-b
```

[Functional inputs](../../tools/decision-coverage/doq_cache_trials.py) · [Stream-credit and framing cases](../../tools/decision-coverage/doq_stream_cases.py) · [Offline checks](../../tools/reference/verify_doq_qualification.py)
