# S00 runner reproducibility follow-up

On 22 December 2026, the S00 build and capture ran again from clean local
copies of the pinned DnsServer `9c161760` and TechnitiumLibrary `e977ca5c`
sources. The .NET SDK was 10.0.405, the runtime was 10.0.16, and the target
was Linux x86_64. This is a same-host reproduction by the implementation
reviewer. An independent reviewer has not adjudicated it.

The first run used the existing runner build settings. Its two new processes
returned the frozen 24 TTL results exactly. The five selected library DLLs and
DnsServerCore DLL reproduced the hashes in the [S00 acceptance](review-2026-12-15/ACCEPTANCE.md).
The Runner DLL differed because the .NET build embedded the project checkout's
Git revision in its informational version. The runner's C# source and project
file were unchanged. This changed the runner identity without changing its
observed TTL results.

The capture script now disables source revision insertion for the runner build
and verifies that a full runner rebuild produces the same digest. The pinned
server and library build settings are unchanged. The resulting Runner DLL
matched a separate build from the older `1b9faa1` project checkout using the
same runner sources and flags.

| Observation | Result |
| --- | --- |
| Stable Runner DLL SHA-256 on both project checkouts | `81917d07cbba091ca0f0f5f8497008d9bdb1e32378aa9395a3e170a48178e115` |
| Five library DLLs and DnsServerCore | All six match the accepted S00 hashes |
| Runner rebuild in the new capture | Identical digest |
| New reference process IDs | 2444959 and 2444972 |
| TTL comparison | 24 of 24 exact matches in each process |
| Comparator controls | One-second change, missing ID, duplicate ID and error-to-value change rejected |
| Assembly mismatch control | Rejected before capture |
| New build manifest SHA-256 | `4549250c0f48fdadc3f945bc3ea68cb369384909e5291f4b15d444e8a63bd783` |

The frozen expected file still has SHA-256
`15947a45075f814465dc214849a0a0d871c56d3e911ea8091edb5c59882109e1`.
The new source build, comparison rules and outcomes leave the accepted TTL
answer unchanged. The ignored `.reference/evidence-before-runner-fix` and
`.reference/evidence` directories retain the raw same-host runs. This follow-up
does not close independent review or the reference dependency advisory
recorded in the S00 acceptance.

The [reproduction checker](../../tools/reference/check_s00_reproduction.py)
also verifies the physical DLL bytes, both process loads, the frozen TTL bytes
and five negative controls. A separate
[GitHub Actions workflow](../../.github/workflows/s00-reference.yml) runs the
pinned build and checker on an independent Linux host when its S00 inputs change
in a pull request. [Run 51048077644](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/51048077644)
passed on GitHub's `ubuntu-latest` runner at candidate commit `13c741e`:
the pinned build and frozen reproduction checker both succeeded. The checker
requires the six accepted reference assembly hashes, repeatable Runner hash,
two distinct process captures matching all 24 frozen TTL cases and five
rejected controls. This supplies a second-host execution. Independent review
and the separate S00 advisory disposition remain open.
