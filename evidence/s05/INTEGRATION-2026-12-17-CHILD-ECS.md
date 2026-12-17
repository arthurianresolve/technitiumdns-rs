# S05/S06 replay after child lookup and ECS evidence, 17 December 2026

This is a local integration observation, not an acceptance review. The clean
`dev` candidate was `16ce75bea13e0c7b153f5a1a9f0a203adeb1d815`, including
the remote child-lookup commit `ceb61da3525b4fd688e66d8e60fa47946a991a62`.
`origin/plan` was `d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust was
1.99.1 on `x86_64-unknown-linux-gnu`; `Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
The default-feature `target/debug/tdnsd` SHA-256 was
`6d5a90593bd644c4cdb5e63fb710bb3964163791263183905a7e3db31cf77af7`.
The native, zone and independent child scripts had SHA-256
`fab16a5aa357355a74571997fd3cfa42c5527a3ab549e2eb6b87e22d368c897d`,
`67c4a9a44f0d1cdb83dbca93d26111574c5767aadb82b71316f8d7edf674df5b`
and `a2ff42e38efe80ce1b62b01a4f2958e857a60665af8308eb98e0a5abaccc07c6`.

From the repository root, these commands passed. The two replay scripts each
ran two passes; the signed child command was run twice in separate disposable
user and network namespaces with loopback only. The optional Python environment
under ignored `.reference/s06-child-venv/` contained `dnspython[dnssec]` 2.9.2
and `cryptography` 51.0.1. No Python package was added to the daemon or CI.

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_native.sh'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_zones.sh'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
```

Each native pass matched the fallback and 80 cold/warm route pairs. Its referral
comparison checked 24 unbound-view matches, 26 bound-view matches including
child completion and warm reuse, twelve documented stricter refusals across
both profiles and two direct unbound referrals. Eight native admission outcomes
matched. Q011, Q010 and Q033 reruns checked the local answer, independent peers
for equal and different views in both orders, and the encrypted route. Each zone
pass matched 23 publication snapshots and 126 UDP replies across seven
delegation cases. The signed child check passed four dispositions on each run:
valid signed answer, wrong delegation key, validation disabled with a published
DS, and altered signature. It verified that competing routes saw no peer work.

A direct host invocation of `bash tools/reference/replay_native.sh` failed at
its deliberate namespace guard, before any daemon case. The namespaced rerun
passed; the failure was a harness environment error, not a DNS result.

The [source-zero client-wire comparison](resolver-ecs-zero-coexist-wire-reference.json)
is a separate original-server observation: a source-zero client reached the
controlled peer without ECS despite the primed direct cache, while an ordinary
`/24` client reused the sole retained `/0` entry. The [Q043 review](ECS-CACHE-REVIEW.md)
and [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
retain the Rust standards choice and the difference. These native and signed
child replays do not constitute a matched full-daemon Q043 comparison, an
independent deviation approval, or a full S05/S06 acceptance review. Q043 and
the integrated S05/S06 gates remain open. S07 release work remains separate.
