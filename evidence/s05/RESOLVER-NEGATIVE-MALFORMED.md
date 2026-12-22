# Original-server negative admission at the SOA and EDE boundary

The later [source-bound cache observer](ADMISSION-CACHE-OBSERVATION-92A7F45.md)
directly records negative entries and failure-cache reuse for these frozen
native UDP inputs. The earlier packet-only observations below retain their
recorded revisions; independent adjudication remains open.

`S05-NEG-ADMISSION` belongs to `S05-STALE-001` (Q027). The
[frozen inputs](resolver-negative-malformed-inputs.json),
[standalone runner](../../tools/reference/ResolverNegativeMalformed/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_negative_malformed.sh),
[independent wire comparator](../../tools/reference/compare_resolver_negative_malformed.py)
and [normalized report](resolver-negative-malformed-reference.json) define a
development-only original-server observation. Each process started the pinned
server and a controlled peer in its own loopback-only network namespace. The
three names have separate cache keys. Each was queried cold and warm; the
observer verified peer reachability before interpreting zero warm work.

The final pair used source `c4de629bb93b2d24c9730ac8ce4fada043c5dca0`,
.NET SDK `10.0.405`, runtime `10.0.16`, and server processes `4130128` and
`4130182`. The loaded `DnsServerCore`, `TechnitiumLibrary.Net` and
`DnsServerCore.ApplicationCommon` SHA-256 digests were respectively
`7ad006125926ecd437bc4c6ba7ba1be5b9a293b22c0d75553c8c198198d31178`,
`222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f`,
and `414ec1cae26154f247bed39a20f11eb3f492a67f0f7573de0687994ee87b45bc`.
The runner DLL digest was
`4c02ed667ad24e0fa61c6dee67b2bc1ac8d2d0328aa4ec48f1c118623906a20e`.
The normalized report digest is
`b8d419035fbd42450017ac0ea86f0e6975df1af278268682257d479729fe7fcc`.

| Injected upstream result | Cold client and peer | Warm client and peer | Direct original cache record |
| --- | --- | --- | --- |
| NXDOMAIN, covering `example` SOA TTL 30/MINIMUM 20 | NXDOMAIN with that SOA; one peer query | Same NXDOMAIN and SOA; zero peer queries | `NegativeCache` TTL 20 |
| NXDOMAIN, unrelated `unrelated.test` SOA with the same timers | NXDOMAIN with the unrelated SOA; one peer query | Same NXDOMAIN and unrelated SOA; zero peer queries | `NegativeCache` TTL 20 under the queried name |
| NXDOMAIN, covering SOA with one-byte EDE option | SERVFAIL, EDE 23 with the exact stream-read diagnostic and EDE 13; two peer queries | Same SERVFAIL and EDE; zero peer queries | `FailureCache` TTL 10 with `NetworkError: IO error` and the stream-read diagnostic |

The malformed-EDE retry reused its DNS transaction ID while changing the UDP
source port. The first peer query had EDNS; the second had no OPT. The
controlled peer returned the same one-byte EDE option in both replies, so
the second reply still contained a malformed OPT even though its request did
not negotiate EDNS. The report retains the complete client, peer and injected
wire. The comparator independently parses the question, SOA owner and fields,
EDNS options, EDE codes/text and direct cache records. It verifies all source
digests, three loaded assembly identities/SHA-256 values, the runner DLL hash,
distinct process IDs and both process outcomes. Random peer IDs and loopback
ports were verified before normalization; SOA and cache TTLs were bounded.
Nine deliberate controls were rejected, covering the unrelated owner,
malformed option, retry count, diagnostics, cache state, warm peer work,
assembly/source digests and process independence.

```sh
bash tools/reference/capture_resolver_negative_malformed.sh
python3 -B tools/reference/compare_resolver_negative_malformed.py --report evidence/s05/resolver-negative-malformed-reference.json
```

The initial fixture with a 700 ms forwarder timeout failed before server
startup because the pinned setter requires at least 1,000 ms. Its failed
stderr/build remains ignored under `.reference/resolver-negative-malformed-runs/run.RKMdMN`.
The first supported-timeout pair at source `f5bf99e` was provisional and is
retained under `.reference/resolver-negative-malformed-runs/run.1uirO5`;
the final strict pair is under `run.kvDz9x`. No raw capture is committed.

The Rust paths require a covering SOA. The direct UDP forwarder examines raw
peer options before response shaping, then strips a one-byte EDE from both the
cold client reply and the retained cache entry. [RFC 8914 §§3 and 6](https://www.rfc-editor.org/rfc/rfc8914.html)
make EDE supplemental: a malformed diagnostic does not invalidate the DNS
denial. [RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5)
supports caching the covering-SOA NXDOMAIN. Commit `0124c25` changed the
direct-path policy accordingly while leaving unrelated SOA and other unknown
OPT rejection intact. A current-source pre-change run passed the old no-cache
tests; the revised EDNS and no-EDNS cold/warm regressions then failed against
that old source with zero entries instead of one. Their failed logs and the
corrected 7/7 run remain ignored under
`.reference/negative-malformed-rust-runs/`. The corrected full
`tdns-resolver` suite passed 139 tests on Rust 1.99.1; strict Clippy and
formatting passed. Both revised regressions require one cold peer query,
zero warm peer queries, NXDOMAIN with covering SOA on each client reply and
no one-byte EDE on either reply. The existing well-formed EDE regression
continues to require its diagnostic on a warm EDNS reply.

The [exact-input native daemon pair](resolver-negative-malformed-daemon-current-a.json)
and [independent repeat](resolver-negative-malformed-daemon-current-b.json)
used the original client queries and injected peer bytes, changing only the
peer transaction ID. At committed source `f8901a267d31b5fc065a9ce611231cf9f5087f5d`, a
fresh locked offline Rust 1.99.1 build produced daemon SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`.
Daemon PIDs `302202` and `302295` yielded identical typed rows and rejected six
comparison controls. Both served the covering-SOA and one-byte-EDE scenarios
as NXDOMAIN with SOA TTL 20 and no client EDE, using one cold and zero warm
peer queries. For the unrelated SOA, both returned SERVFAIL with no SOA,
using one cold and zero warm peer queries. Direct native cache metadata was
not observed; zero warm peer work is a measured packet fact, not a direct
cache-state read. The [pre-policy pair](resolver-negative-malformed-daemon-pre-ede-policy-a.json)
and [repeat](resolver-negative-malformed-daemon-pre-ede-policy-b.json) retain
the earlier source-bound observation; its client and peer rows are identical.
The immediately preceding [first report](resolver-negative-malformed-daemon-current-pre-positive-ede-a.json)
and [repeat](resolver-negative-malformed-daemon-current-pre-positive-ede-b.json)
at `0124c25` also agree. Their source and executable digests remain historical.

The original SERVFAIL with EDE 23 and 13 after a one-byte upstream EDE differs
from Rust's NXDOMAIN with no EDE. The original diagnostic is visible on the
client wire and in its FailureCache; the Rust daemon pair did not observe a
corresponding internal reporting record. This standards-oriented client and
reporting difference, the stricter unrelated-SOA result, stale-state effects
and broader Q027 matrix remain pending independent adjudication and S05
acceptance.
