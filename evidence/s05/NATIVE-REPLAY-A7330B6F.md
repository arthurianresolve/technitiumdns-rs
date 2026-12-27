# Native resolver replay after the signature-expiry correction

The [verifier](../../tools/reference/verify_evidence.py) checks these reports
against the runtime and preserves the [previous replay](RUNTIME-REPLAY-D91AAE8D.md)
under its original digests. The ECS and minimized-name runs used `a7330b6f`.
The stale-referral runs used `a60e9b9b`. Both revisions have identical
workspace crates, vendored code, manifests and lockfile. The ordinary daemons
used for zero-cap ECS and stale referrals have the same executable digest.

## S05-ECS-001

With no client ECS, both the reference and Rust omitted ECS upstream and
in both replies. With explicit client ECS, both sent source /0 upstream.
Technitium returned /0 on the first reply and the client /24 with scope
zero on the second. Rust returned the client /24 with scope zero both
times. Each route needed one cold query and zero warm queries. The
[paired reports](resolver-ecs-cap-zero-native-a7330b6-pair.json) cover four
daemon processes and nine rejection controls. The daemon probe did not
observe cache records directly.

The [unsolicited ECS pair](resolver-iterative-unsolicited-ecs-native-a7330b6-pair.json)
used ten distinct processes and rejected six mutations. With validation
on and off, Rust returned SERVFAIL without AD or ECS. It made four cold
peer queries, none on warm reuse and one after failure expiry. The
[Technitium reference](resolver-iterative-unsolicited-ecs-reference.json)
accepted the unsolicited scoped answer.

## S05-NEG-MINIMIZED-001

The [earlier daemon](resolver-iterative-nxdomain-before-eca6ffa-peer-a7330b6.json)
returned SERVFAIL after four queries without validation and eleven with it.
Both runs queried NS at the terminal name. With the same peer binary, the
corrected daemon passed 36 scenarios in each of [run A](resolver-iterative-nxdomain-a7330b6-a.json)
and [run B](resolver-iterative-nxdomain-a7330b6-b.json). The checker verified
360 replies and rejected nine mutations.

## S05-STALE-002

After an incomplete referral, [Technitium](resolver-stale-referral-reference.json)
cached empty NOERROR. Rust served stale A with EDE 3 and TTLs of 10 and
9 seconds. The [observer](resolver-stale-referral-cache-a60e9b9.json)
confirmed that both reads selected the retained generation with an active
retry and no outstanding lookup. A [fresh answer](resolver-stale-referral-recovery-a60e9b9.json)
cleared retry state whether the retry or stale deadline expired first.

The first attempt stopped before measurement because the sparse checkout
omitted the [S04 wire reference](../s04/core-wire-reference.json). After
restoring the reference inputs from Git, the capture ran twice on the
ordinary daemon and twice on the instrumented daemon. These observations
cover unscoped native UDP and await independent review.
