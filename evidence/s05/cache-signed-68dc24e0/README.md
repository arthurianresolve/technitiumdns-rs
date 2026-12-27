# Current signed cache requalification

All five signed cache campaigns were recaptured at `c15e7385` against the
current complete runtime tree. The fixture-root stock daemon and validation peer
are bound to [the integrated forwarder build](../integrated-forwarder-68dc24e0/build.json).
The separate generic cache observer is bound to
[the current cache-state build](../cache-state-68dc24e0/report.json). Each unchanged
schedule ran twice per role in fresh loopback namespaces. Source commits,
executable hashes, observer overlays and process identities remain explicit.

| Campaign | Cases per run | Fresh resolver daemons | Observer snapshots |
| --- | ---: | ---: | ---: |
| Private-source routes | 92 | 368 | 432 |
| TCP routes | 42 | 168 | 168 |
| Additional routes | 46 | 184 | 184 |
| Iterative boundary | 12 | 48 | 96 |
| Checked UDP ECS | 2 | 8 | 24 |

Private prefixes remained off the upstream wire, public controls reached the
peer, and warm reads required no additional peer queries. Checked and checking-
disabled cache partitions, source binding, encrypted route identity and direct
cache snapshots matched the unchanged expectations. Iterative and DNSCrypt ECS
startup admission used a separate fresh locked MSRV build with features
`dnscrypt,tdns-resolver/fixture-roots`, including the ECS-disabled readiness
controls. Compiler messages and the admission executable hash are retained in
that campaign's build record.

Raw peer packets remain in ignored storage. The existing normalizer and packager
reproduced the five deterministic compressed reports. The signed UDP attempt
using cryptography 51.0.1 was rejected by the existing 43.0.0 guard before
observations. Its log is retained separately; the successful complete retry used
the system cryptography 43.0.0. Other captures completed without a substituted
or reused process. Expected results were not regenerated from Rust output.

```sh
python3 -B tools/reference/verify_private_ecs_routes.py
python3 -B tools/reference/verify_iterative_cache_boundary.py
python3 -B tools/reference/verify_udp_checked_ecs_cache.py
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_private_ecs_routes.py tools/reference/test_iterative_cache_boundary.py tools/reference/test_udp_checked_ecs_cache.py
```

The TCP and additional private schedules use the same verifier with their
original logical schedule directories. Reproduction follows
[the archived procedure](../cache-signed-608c18b5/README.md#reproduction), supplying
current retained stock, observer and peer executables. Earlier compressed
archives and their measured build identities remain separately pinned.

This is scoped functional evidence. Independent review, compatibility
adjudication and slice acceptance remain open; no accepted structural coverage,
performance qualification or RFC 8198 aggressive-synthesis credit follows.
