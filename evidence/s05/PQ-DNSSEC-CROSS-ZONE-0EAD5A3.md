# Cross-zone DNSSEC aliases through PowerDNS and Rust

Q044 case `S05-PQ-DNSSEC-002`. At `0ead5a3`, PowerDNS Recursor and the
Rust native resolver queried the same PowerDNS authority with a synthetic
Ed25519 root anchor. The Rust daemon served ordinary and advertised-PQ
views. The authority signed one child zone with Ed25519 and another with
ML-DSA-44. The third child was unsigned.

Each run tested four CNAME directions, each ending in A, NODATA, and NXDOMAIN.
PowerDNS Recursor answered 12 reads. The ordinary and strict Rust views each
answered 12 cold and 12 warm reads. All recorded reply fields agreed, including
the CNAME and terminal records, RCODE, AD, EDE, signature algorithms, and
message size. AD was set when both sides of the alias were authenticated.
Replies involving an unsigned zone retained the authenticated portion of
the chain with AD clear.

Two isolated runs produced the same 60 typed replies and per-read peer
observations per run. Each run recorded 55 authority requests from PowerDNS
Recursor, 165 from the ordinary Rust view, and 207 from the strict Rust view.
All 48 warm Rust reads across the pair made zero authority requests. These
counts describe the tested paths and cache settings. PowerDNS used iteration
while Rust used native forwarding.
[Run A](pq-dnssec-cross-zone-0ead5a3-a.json) · [Run B](pq-dnssec-cross-zone-0ead5a3-b.json)

The offline verifier checks both runs and rejects reused process IDs, incorrect
peer attribution, warm peer work, and a typed reply mismatch. Cross-zone
signature failures, encrypted forwarding, policy changes during a DS
transition, and independent compatibility review remain open.

## Current-source refresh at `c1de0ef`

Two fresh isolated runs at `c1de0ef10e5c10b857deba618b4a17370a16c691`
repeated this schedule against the pinned PowerDNS Authoritative and Recursor
builds. Each run matched all 60 typed replies: 12 Recursor replies and 24 cold
or warm replies for each Rust view. The Rust replies matched the Recursor's
typed CNAME, terminal answer, DNSSEC proof algorithms, flags, EDE and message
size. Across each run, the Recursor made 55 authority requests, ordinary Rust
made 148, and strict Rust made 187. All 48 warm Rust reads across both runs
made zero authority requests. These request counts reflect the current cache
and route behavior; they differ from the historical run above.

[Current run A](pq-dnssec-cross-zone-c1de0ef-a.json) ·
[Current run B](pq-dnssec-cross-zone-c1de0ef-b.json)

Both reports bind the daemon runtime source to the candidate commit. The
cross-zone signature-failure cases, encrypted forwarding, policy changes
during a DS transition, pinned-Technitium comparison and independent
compatibility review remain open, so this refresh does not close Q044.

Use the [pinned PowerDNS packages and dependencies](PQ-DNSSEC-POWERDNS-RECURSOR.md#reproduction).
Build Rust with locked Rust 1.99.1 and feature `tdns-resolver/fixture-roots`.
Run the [capture harness](../../tools/reference/replay_cross_zone_dnssec.py) in a
fresh loopback-only network namespace for each repetition.

```sh
python3 -B tools/reference/verify_cross_zone_dnssec.py \
  evidence/s05/pq-dnssec-cross-zone-0ead5a3-a.json \
  evidence/s05/pq-dnssec-cross-zone-0ead5a3-b.json
```
