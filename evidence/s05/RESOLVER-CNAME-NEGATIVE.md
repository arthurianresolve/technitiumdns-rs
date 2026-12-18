# S05-ECS-001 original CNAME-to-terminal-negative capture

Status: **pinned-original capture and exact-input Rust daemon comparison complete; Q043 review open**. The [frozen inputs](resolver-cname-negative-inputs.json) and [normalized original report](resolver-cname-negative-reference.json) describe unsigned UDP forwarding with explicit client ECS. The original source is DnsServer `9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`. The [standalone .NET 10 runner](../../tools/reference/ResolverCnameNegative/Program.cs), [capture script](../../tools/reference/capture_resolver_cname_negative.sh), and [comparator](../../tools/reference/compare_resolver_cname_negative.py) are development-only. They use fresh loopback-only network namespaces and never contact a live resolver.

Two complete capture invocations, `.reference/resolver-cname-negative-runs/run.giKT5q/` and `run.16XnC3/`, each executed NXDOMAIN and NODATA twice in four distinct original-server processes. All eight process IDs were distinct. Both invocations produced the same normalized result and source SHA-256 map at committed harness source `83df914170162c7071149abb8bb041fed70eb281`. Their independently built runner DLLs had the same SHA-256, `9508b3fe6a60c9026f6dd4d6ebe0fb133c3eaab59563f6ad63abad5604b076ce`; the normalized result digest was `8c27e034756ca5e95c057ac99f44892a45bdba611dfcb67d56acebcf86feb6cc`. Each comparison rejected twelve cause-specific mutations, including client RCODE, CNAME target, client and peer ECS scopes, terminal peer RCODE, both cache scopes, warm peer work, loaded assembly digest, process reuse, source digest, and peer observer removal. The report lists the four actual loaded assembly identities and hashes, input digest, source blobs, process IDs, and typed outcomes.

The comparator now also preserves the two client TTLs as typed observations. Fresh original captures in `.reference/resolver-cname-negative-runs/run.qbfrFm/` and `run.Y9S4Rt/` agreed across eight distinct .NET processes at committed source `a54af9e80637f74593a9795190f664b5821ef65f`. Both client CNAME and SOA TTLs were **60** on cold and warm replies in NXDOMAIN and NODATA modes. The two captures agreed on their source SHA-256 map and runner DLL SHA-256 `9508b3fe6a60c9026f6dd4d6ebe0fb133c3eaab59563f6ad63abad5604b076ce`; each rejected the same twelve controls. The current normalized original report is from the first of these captures. Earlier runs remain under ignored `.reference/` for the regression record.

| Original observation | NXDOMAIN | NODATA |
| --- | --- | --- |
| Client cold and warm | CNAME `alias.lab.example` → `missing.lab.example`, SOA for `lab.example`, RCODE 3, both TTL 60 | Same CNAME and SOA, RCODE 0, both TTL 60 |
| Client ECS | source `/24`, scope `/24` on both replies | source `/24`, scope `/24` on both replies |
| Peer work | cold: alias A then target A; warm: zero | cold: alias A then target A; warm: zero |
| Peer ECS scopes | alias `/16`, terminal denial `/24` | alias `/16`, terminal denial `/24` |
| Direct cache listing | alias CNAME `/16` at TTL 60; terminal negative `/24` at TTL 45 | Same scopes and TTLs, terminal code `NoError` |

The cache observations distinguish the two RRsets: the alias metadata reports `/16` and the terminal negative metadata reports `/24`. The client reply uses the narrower `/24` scope. This fixture measured a warm read only within the same `/24`; reuse across the rest of the alias `/16` remains unmeasured. The 100 ms post-reply peer observer window measured zero late requests; this is a measured zero, not missing evidence. The report does not include raw packets, port numbers, query-log lines, or private configuration. Those remain under ignored `.reference/` directories.

An earlier committed-source run in `run.rQOeBJ/` completed all four DNS trials and twelve controls but failed its offline report check because the in-memory comparator used tuples for peer-query pairs while JSON stored arrays. The comparator correction is commit `830e524`. Two subsequent full captures in `run.mY3ymt/` and `run.TsaCX0/` agreed on DNS results but had different runner DLL digests: the .NET SDK embedded different unrelated workspace Git revisions while other commits advanced `dev`. Commit `83df914` disabled that informational version stamp in this runner and its capture command; the final two independent builds above reproduced the same DLL hash. These failures are harness/provenance observations, not original DNS behavior.

## Native Rust daemon comparison

The [native replay script](../../tools/reference/replay_native_cname_negative.py) and [capture wrapper](../../tools/reference/capture_native_cname_negative.sh) used the same frozen input and synthetic peer in fresh loopback-only namespaces. The [first](resolver-cname-negative-native-a.json) and [second](resolver-cname-negative-native-b.json) normalized reports came from four distinct daemon processes at committed source `ea0094d0efe82186c291d7676fba81df93317651` and executable SHA-256 `9adf4b988fc9dee99b52a7e5b225a264b37a815cf320d7ff8f58080cb5306b74`. The [paired comparison](resolver-cname-negative-native-pair.json) found identical typed observations and rejected seven mutations across client replies, peer work, observer status, executable digest, and process identity. Raw packets and per-process configurations remain under ignored `.reference/native-cname-negative-runs/`.

Rust returned the same CNAME target, SOA owner, RCODE, client ECS source `/24` and scope `/24` for both cold and warm clients. The second client caused **zero** peer requests in each mode, and the 100 ms post-reply observation measured **zero** late requests. Rust sent the cold alias A and terminal A queries seen in the original, then one additional alias CNAME query; the original used two peer requests, while Rust used three. Rust returned CNAME and SOA TTL **45**; the original returned **60**. These differences are preserved in both native reports. The Rust direct cache records and their separate `/16` alias and `/24` terminal scope metadata were **not observed**, so the original direct-cache observations have no candidate parity claim. The Rust reply's `/24` scope and warm behavior were observed.

Unsigned reply equivalence does not establish signed alias or denial validation. The extra peer query, client TTL differences, direct-cache metadata gap, and broader scope-mismatch matrix still need adjudication. Q043 and integrated S05/S06 acceptance remain open.

## Reproduce

With the isolated .NET SDK 10.0.405 and pinned original builds under `.reference/`, from a checkout containing current `origin/dev` run:

```sh
bash tools/reference/capture_resolver_cname_negative.sh
python3 -B tools/reference/compare_resolver_cname_negative.py --report evidence/s05/resolver-cname-negative-reference.json
bash tools/reference/capture_native_cname_negative.sh
python3 -B tools/reference/replay_native_cname_negative.py --compare evidence/s05/resolver-cname-negative-native-a.json evidence/s05/resolver-cname-negative-native-b.json
```

The capture script fetches `origin`, checks the two upstream commits, builds the runner deterministically, verifies loaded assembly SHA-256 identities, performs four fresh loopback-only trials, and writes raw ignored observations plus a normalized `comparison.json` to the printed run directory. Copy only a reviewed normalized result to this evidence directory. The offline report check requires committed source blobs and no .NET runtime.
