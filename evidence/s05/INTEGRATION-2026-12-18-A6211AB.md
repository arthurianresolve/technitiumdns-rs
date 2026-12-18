# S05/S06 implementation-source rerun at `a6211ab`

18 December 2026. `dev` and `origin/dev` were
`a6211ab4d1339635bfcb2318da63a47d6a13f68a`; `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. `git fetch origin dev plan`
preceded the local build and evidence checks. `Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`;
the standalone resolver trial lock was
`8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The locally built ordinary `target/debug/tdnsd` SHA-256 was
`7fa796d772d55057fd9493ebc00b4c2d02ed75801d5696fddd20b65191975cc6`,
equal to the [earlier implementation-source build](INTEGRATION-2026-12-18-8652A21.md).
The later commits added reference evidence and Rust tests; they did not change
production Rust source.

| Check on `a6211ab` source | Observation |
| --- | --- |
| Rust 1.99.1 workspace | [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50252353422) passed locked offline build and tests, formatting and strict all-target Clippy. |
| Integrated daemon | Verify passed two-pass DNS service, IPv6 ECS, expired ECS, authority, zone and native forwarding/referral/view/admission replays in isolated loopback namespaces. It also passed decoder comparison, package smoke, source removal/restoration, optional DNSCrypt transport and independent peer checks. |
| Resolver trial | [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50252353485) passed on this exact commit, including the paired DNSSEC and signed-negative daemon matrices. |
| DNSCrypt decision evidence | [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50252353308) passed on this exact commit. |
| Unsolicited ECS original | [UDP](resolver-ecs-unsolicited-reference.json) and [TCP](resolver-ecs-unsolicited-tcp-reference.json) pinned-original captures each matched in two independent process pairs. Each comparator rejected nine controls. Both routes served the scoped A warm across clients and retained it without ECS metadata in direct cache lookup. The [Rust UDP and TCP regressions](../../crates/tdnsd/tests/resolver_failure.rs) reject that answer and are included in the locked workspace tests. |
| Offline checks | The evidence verifier checked the pinned TCP report and 43 registered differences; the API plan checker reported 287 pairs, one fallback, 62 matching client paths, two variants and eight scenarios. These checks do not grant independent review approval. |

## Reproduction

```sh
git fetch origin dev plan
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited-tcp
cargo +1.99.1 build --locked --offline -p tdnsd
sha256sum Cargo.lock tools/resolver-spike/Cargo.lock target/debug/tdnsd
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py
```

The first two commands use the isolated development-only .NET 10 reference
runner and leave raw process output in ignored `.reference/` directories. They
are reproducible instructions, not CI steps. Verify and Resolver trial run the
workspace and isolated daemon commands defined in the linked workflows. The
local run executed the TCP capture twice, compared both process pairs and
confirmed byte-identical normalized reports. The current report committed only
the normalized comparison, synthetic inputs and reviewer-facing observations.

This rerun checks current source, not independent S05/S06 acceptance. Q027's
stale-answer differences, Q040's signed-denial difference and EDE diagnostic,
Q043's remaining ECS matrix and native opt-in gap, independent decisions on
the 43 registered compatibility deviations, and dedicated-host performance
evidence remain open. S07 remains planned pending integrated acceptance.
