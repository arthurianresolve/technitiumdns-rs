# S05 native DoT SNI correction

17 December 2026. `S05-FORWARD-002` (Q033), candidate commit
`ec895908b508917d5f1dc1aa501993657e759407` on `dev`, based on
`0ea65b2c5f80ed3b294e03391639b5c822ed5587`. This is a candidate
transport correction, not S05/S06 acceptance. A later original-server
ClientHello capture is recorded below.

## Cause and implementation

Hickory 0.26.4's DoT exchange sets `ClientConfig.enable_sni = false` after
receiving a configured TLS server name. It authenticates the certificate name
but cannot select a named virtual host on a shared IP address. The earlier
[encrypted trial](RESOLVER-SPIKE.md#encrypted-forwarding-transport) measured
that omission. The native resolver now handles DoT in its connection provider
using Hickory's lower-level TLS stream and multiplexed DNS exchange. It uses
the existing configured name and TLS trust, source bind, request timeout and
maximum active-request setting, and enables SNI. The connection attempt and
TLS handshake share the configured timeout. Other protocols still use their
existing provider paths. The explicit-peer forwarder already sent SNI through
`TlsTrust::connect`.

The standalone encrypted fixture now selects its certificate only when the
ClientHello names `peer.lab.example.com`. The daemon replay also requires
that exact observed SNI value for every DoT peer request. A successful DNS
exchange through this fixture therefore requires SNI; the other reply and
peer-work assertions remain in place. The fixture uses disposable credentials
and loopback only.

## Verification

Rust was `rustc 1.99.1 (58cf8f9c3 2026-10-13)` on Linux x86-64. The
workspace and standalone lockfile SHA-256 values were respectively
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The built fixture-root daemon SHA-256 was
`1d7ca096fc7091305d3bd2510076131303292eb2fb90f775d201f418f071665c`;
the standalone peer SHA-256 was
`501cc92601abfd334809a2928ea3c714bce1316f64c87bfadd97b585f3e75055`.

After fetching `origin/dev` and `origin/plan` before each test, the following
commands exited zero:

| Check | Observation |
| --- | --- |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver` | 88 passed, zero failed |
| `cargo +1.99.1 clippy --locked --offline -p tdns-resolver --all-targets -- -D warnings` | passed |
| `cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation` | passed with refreshed standalone lockfile |
| `cargo +1.99.1 clippy --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation --all-targets -- -D warnings` | passed |
| `cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots` | passed |
| `python3 -Bu tools/reference/replay_daemon_dnssec.py` in two independent network namespaces | 33 paired daemon cases per run, including ten DoT cases; both runs passed |

The replay checked the original's normalized cold, warm, CD and checked-after-CD
client replies, peer request counts, selected source and listener, validation
intent, and warm silence. It checked DoT SNI `peer.lab.example.com` with no
ALPN and DoH SNI with `h2`. Signed stale and negative-proof controls also
passed. The two final raw logs remain ignored at
`.reference/sni-runs/final-pass{1,2}.log`. An earlier environment-only attempt
failed before the peer started because this host lacks `sysctl`; its ignored
log is `.reference/sni-runs/pass1.log`. Writing the namespace's `/proc` setting
directly corrected that setup failure.

To reproduce the isolated daemon matrix after building both binaries:

```sh
git fetch origin dev plan
timeout 90 unshare --user --map-root-user --net sh -ec '
  ip link set lo up
  printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
  python3 -Bu tools/reference/replay_daemon_dnssec.py \
    target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike host
'
```

## Original-server ClientHello follow-up

The original [DoT reference runner](../../tools/reference/ResolverViews/ResolverDotForwarding.cs)
now records the TLS ClientHello name at certificate selection. Two separate
paired capture runs, `run.Of78nb` and `run.9U7Z1J`, each used four independent
.NET processes. A third run, `run.XVZKvR`, verified the updated capture script
executes both comparators automatically. All three produced the same
[normalized SNI report](resolver-dot-sni-reference.json)
with SHA-256 `613d8aa6b0b29d4aaabda31f9311bf37ea068807fa798d37f6fc2a097d2363cf`.
The valid trial sent `localhost` and made one DNS peer request; the wrong-name
trial sent `wrong.localhost` and made **zero** DNS peer requests. Both TLS
handshakes were observed. The existing normalized reply and peer-work report
remained byte-for-byte identical, with SHA-256
`4167c72620ff0ebb516c6af2b01c002f150fdec302fa5ca0c17b029fd4992a6e`.

The [independent comparator](../../tools/reference/compare_resolver_dot_sni.py)
checks the four loaded assembly identities and digests, process independence,
and matching ClientHello observations. It rejected changed valid-name SNI,
changed wrong-name SNI, removed ClientHello, changed assembly digest, and
reused process identity controls in each run. The report and original inputs
have ordered group digest
`92d80345855c9af37df15769e3defd57daf595a6abd05e2187ea8aef9e8213f6`.
Raw observations remain ignored under `.reference/resolver-dot-forwarding-runs/`.
Reproduce both paired comparisons with
`bash tools/reference/capture_resolver_views.sh --dot-forwarding`, then verify
the committed normalized report with `python3 -B tools/reference/verify_evidence.py`.

This establishes that the pinned original sends its configured TLS name for
these two outbound DoT routes. The Rust SNI correction restores that measured
behavior; the stricter `peer.lab.example.com` fixture remains a candidate-only
control. S05/S06 integrated acceptance, independent deviation decisions and
production load acceptance remain open. Recheck this adapter if Hickory's TLS
connection API changes.
