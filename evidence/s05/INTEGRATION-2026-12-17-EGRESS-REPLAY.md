# Q031 resolver source removal replay, 17 December 2026

This is a candidate-only integration observation, not an acceptance review.
The tested local `dev` revision was
`94dfb21d37d40b35b3d55143c9990fd1a260bb07`, with the
`tools/reference/daemon_egress.sh` user-namespace change pending. The
evidence documents were also being edited; no Rust source was changed.
The checked remote `origin/dev` was
`ceb61da3525b4fd688e66d8e60fa47946a991a62` before the paired replay;
`origin/plan` was `d03cbadf3945341dbd0dcaab774b377c88fa23fb`.
Rust was 1.99.1 on `x86_64-unknown-linux-gnu`. The locked `Cargo.lock`
SHA-256 was `42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
The default-feature `target/debug/tdnsd` SHA-256 was
`95b09033edccbe7058cb3529f30f1653aecce82d37120e35faf9dce3a2c493e7`.
The changed replay supervisor SHA-256 was
`3a3d014020cdf4d57b412048d8e1e386adce4569319859e3731b573ea115b854`,
and the Python replay driver SHA-256 was
`bb1bf952f1fadbb1f219fdbbc3e4129f2f4a54c82901ea963c5f331ca21d24d6`.

The first attempt exited 127 before starting the daemon: this host disables
`setgroups` in a newly created user namespace, so `setpriv --clear-groups`
failed with `Operation not permitted`. A direct `setpriv --keep-groups` probe
passed in the same kind of namespace. The supervisor now selects that flag
only for the explicit 0/0 namespace identity and drops its capability
bounding set. A direct probe observed `CapEff` equal to zero. The existing
nonroot CI path still clears groups. No DNS behavior was inferred from the
failed attempt.

From the repository root, the successful commands were:

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
git fetch origin dev plan
outer_netns=$(readlink /proc/self/ns/net)
sync_dir=$(mktemp -d)
timeout 65 unshare --user --map-root-user --net -- \
  bash tools/reference/daemon_egress.sh "$outer_netns" 0 0 "$sync_dir"
sync_dir=$(mktemp -d)
timeout 65 unshare --user --map-root-user --net -- \
  bash tools/reference/daemon_egress.sh "$outer_netns" 0 0 "$sync_dir"
```

Both replay processes exited 0. Each started six daemon routes with selected
documentation source addresses: UDP, TCP and authenticated TLS over IPv4 and
IPv6. Four established TCP/TLS streams retained their connection identity
before address removal. The supervisor removed both addresses from the
disposable loopback interface; six fresh binds returned SERVFAIL and produced
no peer query. After restoration, all six fresh routes reached the controlled
peer with the configured source. The peer checked source addresses, framing,
question identity and reply data. The two process summaries were identical:

```text
Q031 IPv4/IPv6 UDP, TCP and TLS fresh binds failed during removal and recovered after restoration.
Q031 four established TCP and TLS streams retained connection identity before fresh-bind removal tests.
```

The replay changes only addresses inside a private user and network namespace.
It neither exercises a production interface nor modifies a live DNS server.
The [earlier paired transport observation](../s03/EGRESS-PAIRED.md) and
[daemon source selection record](RESOLVER-DAEMON-EGRESS.md) remain separate.
This rerun checks runtime removal and recovery on the current integrated
resolver. It does not compare the original server's resolver settings path,
prove that an established stream survives address removal, or exercise S09
settings activation. Q031's S09 rerun and S05 acceptance remain open.
