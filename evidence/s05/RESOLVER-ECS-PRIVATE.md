# Q043: original private-source ECS decisions

Status: **source-bound original capture passed; Q043 adjudication pending**. The frozen [input](resolver-ecs-private-source-inputs.json) and [normalized reference](resolver-ecs-private-source-reference.json) cover only S05-ECS-001 on a UDP forwarder with ECS enabled and IPv4 maximum `/24`. The capture source is committed at `fdd2d610be54a3123689027bcb6188b2b65f7f36`. It does not accept S05 or prove the full private-address matrix.

The [development-only runner](../../tools/reference/ResolverEcsPrivate/Program.cs), [capture script](../../tools/reference/capture_resolver_ecs_private.sh) and [comparator](../../tools/reference/compare_resolver_ecs_private.py) used pinned DnsServer `9c16176002f17d88a255180d2668169411dc39e7`, TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, isolated .NET SDK 10.0.405 and loopback-only network namespaces. The runner checked the four actual loaded assembly identities and SHA-256 digests against the S00/S04/BouncyCastle pins. Two complete captures, `run.DdcPf5` and `run.5JX6lR` under ignored `.reference/resolver-ecs-private-runs/`, produced the same normalized non-process fields and runner DLL SHA-256 `2e6d3fa70b008f26fcd63f5ce71130d394d0068ffe007f59b21e33ad67c9ee8d`. All twelve process IDs were distinct. The submitted report is the second capture, SHA-256 `1c084fc1284cb06bf6da2a3a670002e00fb96b402bd39d4cc4bf37ad7c2b4845`.

| Pinned scenario | Peer query and response ECS | Cold and warm client ECS | Peer requests | Direct cached A metadata |
| --- | --- | --- | --- | --- |
| No client ECS; `127.0.0.31` then `127.0.0.32` | None | None, none | 1, 0 | A `192.0.2.71`, ECS null |
| Explicit client `10.77.88.0/24`; same loopback clients | None | Source `/24`, scope `/0`; then no ECS | 1, 0 | Same A, ECS null |
| No client ECS; `192.0.2.31` then `192.0.2.32` | `192.0.2.0/24` both ways, peer scope `/24` | None, none | 1, 0 | Same A, ECS `192.0.2.0/24` |

The comparator checks exact DNS header/question/answer/OPT bytes, client source, one cold and zero warm peer requests, an 80 ms late-peer window, and typed direct-cache metadata. It rejected ten cause-specific mutations, including unsolicited upstream ECS in the private case, missing private cold ECS, missing public upstream ECS, warm peer work, changed cache metadata, changed client A data, loaded assembly digest, source digest and process reuse. Raw packets, ports, per-process settings and full trace lines remain ignored locally; only normalized synthetic evidence is committed.

The pinned [source decision](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4870-L4950) agrees with these observations: it derives ECS from a no-ECS client socket only when the address is not classified private, unless an override is set; it hides ordinary explicit private ECS upstream. The pinned [private predicate](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/NetUtilities.cs#L32-L91) treats TEST-NET `192.0.2.0/24` as public. This capture did not exercise an override, IPv6, other private ranges, the DNS Client management API, or query-log applications.

## Rust candidate and pending differences

The native opt-in resolver in [`native.rs`](../../crates/tdns-resolver/src/native.rs) now withholds inferred ECS for a private socket and withholds an explicit private client prefix upstream. Its focused tests include a route-admitted private/public control in one catch-all view, a global-cache warm hit across private clients, and an explicit private cold/warm control. They are **Rust candidate tests**, not exact-input daemon comparisons to this capture. The route-admitted control uses a synthetic public `8.8.8.31` ingress without sending traffic to that address. Existing explicit TEST-NET ECS fixtures remain eligible. The Rust client receives scope-zero ECS on both cold and warm explicit-private replies; the original warm reply omitted ECS. This intentional response difference avoids a warm-only option loss, but [RFC 7871 §7.1.1 and §7.5](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.5) recommend REFUSED when an intermediate resolver declines to use a supplied ECS address. The present normal-answer choice retains service while withholding the private address upstream; independent adjudication is still required.

Rust additionally withholds **inferred** ECS for TEST-NET and other special-use sockets, whereas the pinned `192.0.2.31` control sent `/24` ECS. Rust also excludes explicit `0.0.0.0/8` beyond the pinned private predicate, and native ECS configuration rejects a zero maximum source cap to avoid ambiguous in-flight/cache identity. The pinned [source-zero capture](resolver-ecs-zero-wire-reference.json) accepted a zero maximum and omitted outbound ECS for its explicit `/0` query; that is a different input schedule. These restrictions require separate deviation decisions and, for the unmatched 0/8 and no-client max-zero paths, new reference observations. Explicit source `/0` propagation remains the separate [existing RFC-based deviation](ECS-CACHE-REVIEW.md#outgoing-ecs-source-cap-and-zero-source-isolation).

Native ECS currently admits only UDP and TCP forwarders. Its encrypted, DNSCrypt and iterative ECS configurations reject activation until their route-specific wire and validation matrices are verified. Two ignored Rust probes retain the adjacent CNAME-to-terminal-NXDOMAIN/NODATA defect: they reproduce SERVFAIL instead of the expected negative result. S05/Q043 remain open, and S08/S09 must separately compare logs, counters, cache-list JSON and diagnostic API output as described in [the reporting record](RESOLVER-ECS-REPORTING.md).

## Reproduce

From a checkout containing current `origin/dev`, with the isolated pinned .NET builds under `.reference/`, run:

```sh
tools/reference/capture_resolver_ecs_private.sh
python3 tools/reference/compare_resolver_ecs_private.py --report evidence/s05/resolver-ecs-private-source-reference.json
```

The script fetches `origin`, checks the branch ancestry, builds deterministically, runs six fresh isolated .NET processes, and writes raw ignored files plus `comparison.json` to its printed directory. Review the process IDs and source/binary digests before copying only the normalized comparison into evidence. Offline report verification needs Python and repository history, not .NET. It checks committed source blobs and the normalized observation, but it does not grant behavior approval.
