# S05-ECS-001 original CNAME-to-terminal-negative capture

Status: **pinned-original capture complete; Rust daemon comparison and Q043 review open**. The [frozen inputs](resolver-cname-negative-inputs.json) and [normalized report](resolver-cname-negative-reference.json) describe unsigned UDP forwarding with explicit client ECS. The original source is DnsServer `9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`. The [standalone .NET 10 runner](../../tools/reference/ResolverCnameNegative/Program.cs), [capture script](../../tools/reference/capture_resolver_cname_negative.sh), and [comparator](../../tools/reference/compare_resolver_cname_negative.py) are development-only. They use fresh loopback-only network namespaces and never contact a live resolver.

Two complete capture invocations, `.reference/resolver-cname-negative-runs/run.giKT5q/` and `run.16XnC3/`, each executed NXDOMAIN and NODATA twice in four distinct original-server processes. All eight process IDs were distinct. Both invocations produced the same normalized result and source SHA-256 map at committed harness source `83df914170162c7071149abb8bb041fed70eb281`. Their independently built runner DLLs had the same SHA-256, `9508b3fe6a60c9026f6dd4d6ebe0fb133c3eaab59563f6ad63abad5604b076ce`; the normalized result digest was `8c27e034756ca5e95c057ac99f44892a45bdba611dfcb67d56acebcf86feb6cc`. Each comparison rejected twelve cause-specific mutations, including client RCODE, CNAME target, client and peer ECS scopes, terminal peer RCODE, both cache scopes, warm peer work, loaded assembly digest, process reuse, source digest, and peer observer removal. The report lists the four actual loaded assembly identities and hashes, input digest, source blobs, process IDs, and typed outcomes.

| Original observation | NXDOMAIN | NODATA |
| --- | --- | --- |
| Client cold and warm | CNAME `alias.lab.example` → `missing.lab.example`, SOA for `lab.example`, RCODE 3 | Same CNAME and SOA, RCODE 0 |
| Client ECS | source `/24`, scope `/24` on both replies | source `/24`, scope `/24` on both replies |
| Peer work | cold: alias A then target A; warm: zero | cold: alias A then target A; warm: zero |
| Peer ECS scopes | alias `/16`, terminal denial `/24` | alias `/16`, terminal denial `/24` |
| Direct cache listing | alias CNAME `/16` at TTL 60; terminal negative `/24` at TTL 45 | Same scopes and TTLs, terminal code `NoError` |

The cache observations distinguish the two RRsets: the alias metadata reports `/16` and the terminal negative metadata reports `/24`. The client reply uses the narrower `/24` scope. This fixture measured a warm read only within the same `/24`; reuse across the rest of the alias `/16` remains unmeasured. The 100 ms post-reply peer observer window measured zero late requests; this is a measured zero, not missing evidence. The report does not include raw packets, port numbers, query-log lines, or private configuration. Those remain under ignored `.reference/` directories.

An earlier committed-source run in `run.rQOeBJ/` completed all four DNS trials and twelve controls but failed its offline report check because the in-memory comparator used tuples for peer-query pairs while JSON stored arrays. The comparator correction is commit `830e524`. Two subsequent full captures in `run.mY3ymt/` and `run.TsaCX0/` agreed on DNS results but had different runner DLL digests: the .NET SDK embedded different unrelated workspace Git revisions while other commits advanced `dev`. Commit `83df914` disabled that informational version stamp in this runner and its capture command; the final two independent builds above reproduced the same DLL hash. These failures are harness/provenance observations, not original DNS behavior.

The current Rust CNAME-negative unit and socket probes are separate candidate evidence. No exact-input Rust daemon comparison against this pinned reference is recorded here. In particular, unsigned reply parity cannot establish signed alias or denial validation, and this two-scope fixture does not establish a broader ECS matrix. Q043 and integrated S05/S06 acceptance remain open. A candidate comparison should check the client reply, both cache scopes, peer sequence and counts, and the total scope used on warm reads, then repeat signed and scope-mismatch controls.

## Reproduce

With the isolated .NET SDK 10.0.405 and pinned original builds under `.reference/`, from a checkout containing current `origin/dev` run:

```sh
bash tools/reference/capture_resolver_cname_negative.sh
python3 -B tools/reference/compare_resolver_cname_negative.py --report evidence/s05/resolver-cname-negative-reference.json
```

The capture script fetches `origin`, checks the two upstream commits, builds the runner deterministically, verifies loaded assembly SHA-256 identities, performs four fresh loopback-only trials, and writes raw ignored observations plus a normalized `comparison.json` to the printed run directory. Copy only a reviewed normalized result to this evidence directory. The offline report check requires committed source blobs and no .NET runtime.
