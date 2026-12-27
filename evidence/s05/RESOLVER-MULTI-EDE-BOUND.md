# S05-MULTI-EDE-BOUND: pinned original TCP observation

The [frozen input](resolver-multi-ede-bound-inputs.json) sends one DNS A query
to the pinned Technitium server through the original Advanced Forwarding app.
Two isolated TCP forwarders receive the query and each sends a complete
41,020-byte SERVFAIL packet containing one 40,960-byte EDE text, with codes 22
and 23 respectively. Each peer packet fits the 16-bit TCP DNS frame length and
the OPT RDLENGTH. The exact peer replies are independently parsed and checked
by the [comparator](../../tools/reference/compare_resolver_multi_ede_bound.py).

The two independent original-server processes both observed a client TCP read
timeout (`OperationCanceledException`) with **no response frame**. Both server
logs contain `System.OverflowException` at pinned
`DnsResourceRecordData.WriteTo:104`, reached from
`DnsDatagram.WriteToTcpAsync:1144` and
`DnsServer.ProcessStreamRequestAsync:2336`. Both controlled peers sent their
packets. The runner does not inspect the server's internal merged diagnostic
list or direct cache state, so it does not prove which internal EDE entries
survived aggregation. The measured client outcome is a timeout, not a received
oversized packet.

The [normalized report](resolver-multi-ede-bound-reference.json) is bound to
source commit `0c05dae341ae32b4425c336b8778788242bbbd02` and the two
pinned upstream revisions. It records process IDs 36418 and 36512, actual
loaded assembly digests, runner DLL SHA-256
`cc92790905b979cf81e826ad0e9d896bab33312bab87f013c9831e8f31428860`,
the typed peer and client results, the exception category and source sites,
and the two server-log SHA-256 digests. The report SHA-256 is
`95dda002c20290757077d1175779448a4dbb692ea3a030cad1094dc6918b8779`.
Eight deliberate changes to payload, peer count, client result, exception,
assembly digest, source digest, process independence and namespace isolation
were rejected. Distinct process IDs and each namespace's separation from the
parent establish isolated runs; sequential namespace inode reuse is allowed.

An initial run under ignored
`.reference/resolver-multi-ede-bound-runs/run.WCpm9s` captured the same timeout
and server overflow but the comparator incorrectly required different
namespace inode numbers for sequential runs. That failed observation remains
ignored. The corrected strict run is
`.reference/resolver-multi-ede-bound-runs/run.5nEFXk`; its raw packet captures,
server logs and configurations also remain ignored.

```sh
bash tools/reference/capture_resolver_multi_ede_bound.sh
python3 -B tools/reference/compare_resolver_multi_ede_bound.py \
  --report evidence/s05/resolver-multi-ede-bound-reference.json
```

## Exact-input Rust daemon comparison

The [source-bound Rust harness](../../tools/reference/replay_native_multi_ede_bound.py)
reconstructs the original 54-byte client query, whose SHA-256 is
`9f7e66db3f270be660e7b82be312c0a9e87e37b6714e85c42e9ad635e9fbb127`.
It also reconstructs each original 41,020-byte peer reply, replacing only
its transaction ID with the Rust upstream query ID. With the ID zeroed,
the two original raw packet SHA-256 digests are
`f3d00c9b9b5a8474125e8f76f049efd4a3d5c678bfa1a71797e776800c89840e`
and `26d9b7761d55681dd974ecfb832df0c65d06f1b639223e7cf4b98b52569a0235`;
the generated packets matched both. These constants came from the ignored
pinned-original capture, not from Rust output.

Two isolated Rust daemon processes at source commit
`46d20acc85a10bfb20612a3e57ab38afab408599` returned the same complete
41,136-byte TCP SERVFAIL frame, with TC clear, no answers or Authority, the
newest peer's original EDE 23 and 40,960-byte text, then generated EDE 22
and EDE 13. The older peer's 40,960-byte EDE 22 was omitted to fit the
response. Both peers received one query; neither client responded before the
second peer reply. The original client timed out with no frame. The Rust
result is an intentional compatibility improvement for this exact input.

The [pre-final first](resolver-multi-ede-bound-native-a-pre-final.json),
[second](resolver-multi-ede-bound-native-b-pre-final.json) and
[pair](resolver-multi-ede-bound-native-pair-pre-final.json) preserve the
earlier source-bound result. The pre-scope [first Rust report](resolver-multi-ede-bound-native-a-pre-scope.json),
[independent repeat](resolver-multi-ede-bound-native-b-pre-scope.json) and
[pair comparison](resolver-multi-ede-bound-native-pair-pre-scope.json) record daemon
PIDs 204378 and 204506 at committed source
`fd39f5c09bbbdb0d72a23900a80390b8de2a7eeb`, executable SHA-256
`d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`,
source digests and six rejected changes to client outcome, peer count,
client diagnostics, binary digest, source digest and process independence.
The pair report SHA-256 is
`c435ffbe847f1ccfe1fced369d0cda5645697da68e1d8cb157faffa163327b2d`.
Raw client and peer wire, daemon stderr and build logs remain ignored in
`.reference/native-multi-ede-bound-runs/capture.h8Nx3t` and its two child
run directories. The generated Cargo target was cleaned after the normalized
reports were copied and validated. The [archived first run](resolver-multi-ede-bound-native-a.json),
[second](resolver-multi-ede-bound-native-b.json) and
[pair](resolver-multi-ede-bound-native-pair.json) pin source
`5252a9ae24dbe55fe48fcc114b765e3d2c41620f`, executable SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`,
and distinct daemon PIDs `334232` and `334366`. They retained the same
typed bounded response and rejected six controls. The pair SHA-256 is
`aced822465e65a20cbdc4c4a86e5b5f1c32b055a5db62e82de522b0e537242d3`;
raw observations are ignored under `.reference/native-multi-ede-bound-runs/run.vioaf7ew/`
and `run.5muochx1/`. These earlier reports contain no direct Rust cache
metadata; the later comparison below supplies it.

Check the archived wire reports against their recorded sources. The
[integrated verifier](../../tools/reference/verify_evidence.py) also checks
the paired outcomes. Use the cache replay below for current qualification.

```sh
python3 -B tools/reference/replay_native_multi_ede_bound.py \
  --historical-report evidence/s05/resolver-multi-ede-bound-native-a.json
python3 -B tools/reference/replay_native_multi_ede_bound.py \
  --historical-report evidence/s05/resolver-multi-ede-bound-native-b.json
```

The [wire regression](../../crates/tdns-wire/tests/datagram.rs) exercises the
diagnostic tail bound separately. The original and exact-input Rust outcomes
are now measured, but independent deviation adjudication and S05 acceptance
remain pending.

## Direct explicit-peer cache state

The [replay at `a7330b6f`](multi-ede-cache-a7330b6f.json) matched the
[previous results](multi-ede-cache-d91aae8d.json) in four fresh processes.
The ordinary daemon matched the [default cache build](cache-default-48af38e9/README.md).
The first observer build omitted the declared overlay. The collector rejected
it before measurement. A clean instrumented build produced eight snapshots
with zero retained entries and bytes. Both shared lookups were released.

The [current check](../../tools/reference/observe_multi_ede_cache.py) previously
accepted a changed wire harness or cache probe when the recorded revision
still matched. The [regression controls](../../tools/reference/test_multi_ede_cache.py)
reproduced both omissions. Current verification now checks the wire inputs,
external observation inputs and generated overlay. Archive verification
remains bound to the recorded sources.

The [earlier replay](multi-ede-cache-608c18b5.json) repeats the
same frozen client query and peer packets in two stock and two observer
processes at `608c18b5`. All four return the same complete 41,136-byte
SERVFAIL with EDE codes 23, 22 and 13, one query to each peer, and no early
client response or late peer work.

The stock binary was rebuilt with locked Rust 1.99.1 and default features.
Its SHA-256 is `8afbb5e48fe1931bec3fe2dddfe0724e3684c2f077caaa7204049545d993e074`,
matching the [default cache replay](cache-default-608c18b5/README.md).
The [historical run](cache-state/multi-ede-cache.json) at `381f7921` retains
its original executable identity. The observer uses a separate
Cargo target and changes only the declared development overlay in
`crates/tdns-resolver/src/lib.rs`. The complete runtime trees, lockfile,
toolchain, build logs, overlay and executable digests are recorded.

This `--forwarding-config` path uses the explicit-peer scoped cache. A
preliminary native-pool observer produced no observations and receives no
cache-state credit. The replacement observes the cache actually used by
the frozen schedule. Its eight snapshots cover both peer completions,
the merged result before notification, and shared-flight release in each
observer process:

- The answer cache contains zero entries and zero retained bytes.
- The invalid-response cache also contains zero entries and zero bytes.
- One shared flight remains before notification; none remain after release.
  No single-peer shared flights remain at any observation point.

Each cache's counters are read under its lock and serialized after releasing
it. These are retained-state observations, not peak allocation, heap usage,
latency or concurrent-load measurements. Raw packets, local logs and capture
directories remain outside Git. The frozen wire report's
`direct_rust_cache_state_observed=false` describes that wire-only harness;
the separate observer records supply the direct state.

[Collector and verifier](../../tools/reference/observe_multi_ede_cache.py) ·
[Observer](../../tools/reference/multi_ede_cache_observer.rs) ·
[Rejection controls](../../tools/reference/test_multi_ede_cache.py)

```sh
python3 -B tools/reference/observe_multi_ede_cache.py \
  --verify evidence/s05/multi-ede-cache-a7330b6f.json
python3 -B -m unittest discover -s tools/reference -p test_multi_ede_cache.py
```

The stated direct-cache gap is closed. Independent compatibility review
and integrated S05/S06 acceptance remain open.
