# Positive A admission with EDE diagnostics

The later [source-bound cache observer](ADMISSION-CACHE-OBSERVATION-92A7F45.md)
directly records retained diagnostics and warm cache selection for these
frozen native UDP inputs. The earlier packet-only observations below retain
their recorded revisions; independent adjudication remains open.

`S05-POS-EDE-ADMISSION` is a Q027/S05 compatibility deviation pending
independent adjudication. The [synthetic input](resolver-positive-ede-inputs.json),
[pinned original runner](../../tools/reference/ResolverPositiveEde/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_positive_ede.sh),
[comparator](../../tools/reference/compare_resolver_positive_ede.py) and
[normalized original report](resolver-positive-ede-reference.json) define three
distinct A names, each queried cold and warm. `MinimumRecordTtl = 0` is an
explicit synthetic fixture setting. Each peer sends A `192.0.2.77` with TTL 30
and either no EDE, valid two-byte EDE code 0, or a one-byte EDE lacking the
required 16-bit INFO-CODE. All network traffic remained in a loopback-only
namespace; no production DNS server was contacted.

The original report was captured twice at source `fa6f645654adb212c2949e79383f9e4981631100`
using separate .NET 10.0.16 processes `124012` and `124091`, SDK `10.0.405`,
and the pinned loaded `DnsServerCore`, `TechnitiumLibrary.Net` and
`DnsServerCore.ApplicationCommon` assembly digests. The runner DLL SHA-256 is
`108f2a7338ccd2464b4bf1622625695db844a97c797d0cfb7e566f48e6a70cd2`;
the normalized original report SHA-256 is
`77d256c4fc9f9413a4a4dc8a070c7b9b33924ab93c00caca6299828b85ad45c3`.
Eight original comparator mutations were rejected. Exact original query and
injected reply bytes remain in ignored `.reference/resolver-positive-ede-runs/run.o4uTjT/`.
The [native replay input](resolver-positive-ede-native-inputs.json) commits
only their SHA-256 digests; its generator recreates each synthetic query and
peer reply and checks all six query and three ID-normalized reply hashes
against those committed digests before sending a packet. Independent review
recalculated the digests against both ignored original process captures.

| Upstream EDE | Original cold / warm | Rust cold / warm | Original direct cache |
| --- | --- | --- | --- |
| None | A TTL 30 / A TTL 30; peer `[1, 0]` | A TTL 30 / A TTL 30; peer `[1, 0]` | A TTL 30 |
| Valid code 0 | A TTL 30 with EDE 0 / A TTL 30 without EDE; peer `[1, 0]` | Same client result and peer work | A TTL 30 |
| One byte | SERVFAIL with EDE 23 and 13 / same SERVFAIL; peer `[2, 0]` | A TTL 30 without EDE / same A; peer `[1, 0]` | FailureCache TTL 10; stream-read diagnostic |

The original's second cold peer attempt omitted EDNS but received the same
one-byte EDE option. Rust made only the first peer request.

The [native first report](resolver-positive-ede-native-a.json) and
[independent repeat](resolver-positive-ede-native-b.json) used a fresh locked,
offline Rust 1.99.1 daemon built from source `f8901a267d31b5fc065a9ce611231cf9f5087f5d`,
with executable SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`.
Distinct daemon PIDs `306966` and `307187` produced the same six typed
client/peer rows and rejected six mutation controls, including changed result,
peer work, diagnostic, source digest, executable digest and reused PID. The
native replay did not inspect direct Rust daemon cache metadata; zero warm peer
work is a measured packet observation. An independent read-only reviewer
recalculated all nine packet digests against both original processes and
found no fixture or provenance blocker in the committed native pair. This
review does not approve the behavioral deviation. The separate
[Rust regression](../../crates/tdns-resolver/tests/negative_cache.rs) asserts
the direct forwarder's cache entry and one cold/zero warm peer queries with
EDNS valid, EDNS short and no-EDNS short EDE cases. The pre-fix three-test
failure and corrected run are retained under ignored
`.reference/negative-malformed-rust-runs/`.

The Rust policy is implemented in
[`Datagram::cacheable_unsigned_a_ttl`](../../crates/tdns-wire/src/datagram.rs):
only ECS and EDE15 options are eligible for A admission; other OPT options
remain excluded. The response is sanitized before storage, so a short EDE
does not reach either client. [RFC 8914 §§2, 3 and 6](https://www.rfc-editor.org/rfc/rfc8914.html)
defines the two-byte EDE INFO-CODE and treats EDE as supplemental diagnostics
that must not alter DNS protocol processing. Treating a malformed diagnostic
as separate from the valid A answer is an implementation inference from that
rule. It deliberately differs from the original's SERVFAIL/FailureCache
behavior and original reporting diagnostics. Independent review of the
intentional difference and integrated S05 acceptance remain open.

```sh
python3 -B tools/reference/compare_resolver_positive_ede.py --report evidence/s05/resolver-positive-ede-reference.json
bash tools/reference/capture_native_positive_ede.sh
python3 -B tools/reference/replay_native_positive_ede.py --compare \
  evidence/s05/resolver-positive-ede-native-a.json \
  evidence/s05/resolver-positive-ede-native-b.json
cargo +1.99.1 test --locked -p tdns-resolver --test negative_cache s05_pos_ede_admission
```
