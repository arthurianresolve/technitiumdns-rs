# Original-server negative admission at the SOA and EDE boundary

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

The Rust cache-admission guard requires a covering SOA and rejects an EDE
payload shorter than two bytes. The direct UDP resolver now assesses the raw
peer options before client shaping can remove an unsolicited OPT; it strips
malformed EDE only from the eventual client reply. Its in-process tests send
the malformed case through both EDNS and no-EDNS queries, require a clean
client wire and no negative-cache entry, then force a second peer request.
The earlier EDNS test failed before the client-wire correction at commit
`3fee1e6`; the no-EDNS test failed before raw-option admission at `1108151`.
Their logs remain ignored under `.reference/negative-malformed-rust-runs/`.
The corrected Rust source commits are `775535e` and `0f1770f`.

Retaining these guards avoids letting unrelated or malformed upstream data
suppress a future lookup. The original instead caches the unrelated SOA as a
negative result and caches its own SERVFAIL after the one-byte EDE parse
failure. The direct Rust forwarder returns the upstream NXDOMAIN/SOA without
the malformed EDE and does not cache it; this client result differs from the
original SERVFAIL/EDE 23+13. The native backend independently retains only
EDE payload lengths 2..=256 and requires a covering SOA owner, but filtering
the short diagnostic does not establish whether its otherwise valid denial
enters the native cache. A matched exact-input Rust daemon replay remains
open. `definitive_unsigned_refresh`
uses the SOA denial even when EDE cache admission rejects it, so a stale A
may be invalidated; this probe did not exercise stale state. This intentional
difference and any reporting effect remain pending independent adjudication
and S05 acceptance.
