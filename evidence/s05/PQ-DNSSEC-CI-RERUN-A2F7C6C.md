# Q044 Resolver CI replay at `a2f7c6c`

The GitHub Actions [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50917539914)
completed successfully on source commit
`a2f7c6c86d2f822bdec783259321cfcd0da6925a` with Rust 1.99.1. The later
`ccdb0c680148ac391287b0f0ce302858c37ba492` commit changed only
`evidence/dnscrypt/decisions.json`; its resolver and vendored DNSSEC runtime
source matches the tested commit.

The validation profile build, test suite and Clippy passed. Its unit suite
included supported algorithm 14, 15, 18 and 19 verification, corrupted
signature rejection, unsupported 16/17 handling, mixed classical/ML-DSA-44
chains and advertised-PQ policy checks.

The isolated loopback step `Replay PQ algorithms and hybrid-DoT/ECS
advertised-PQ policy twice` invoked the integrated algorithm-14–19 daemon test
and the advertised-PQ policy daemon test twice. Both invocations of each test
passed. The test output showed valid/bogus dual-signature controls, PQ-only
DNSKEY and leaf controls, CD behavior, and policy cases in ordinary and strict
views. The workflow's subsequent signed-negative and unsolicited iterative ECS
replays also passed.

The CI step wrote per-run JSON summaries below ignored `.reference/` paths but
did not upload those files or the PQ integration test binary as artifacts. The
Actions log proves the test invocations and outcomes, but it does not provide
the per-run typed summaries, their binary digests, or the exporter inputs
needed to publish refreshed source-bound 42-workload and 55-scenario records.
Those committed records remain historical. This CI rerun does not close Q044,
the algorithm-18 rollover gap, pinned-original interoperability, decision
coverage, independent review, or S05 acceptance.
