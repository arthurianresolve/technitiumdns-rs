# Q022 Rust feed cache and restart replay

Tested on Linux x86_64 with Rust 1.99.1 from `dev` at base
`869b6f793908caf268d836987941c885bef78059` and the feed-cache change in this
commit. The ordinary build uses standard-library file I/O and the workspace's
existing SHA-256 implementation.

The Rust test uses the [reviewed original states](list-refresh-reference.json)
and the [independent input schedule](list-refresh-inputs.json). It checks all
42 states across both feed formats and seven variants. Each state checks the
acceptance or retention of A and B separately, both body digests, the server
modification time and all seven membership inputs with source attribution.
The restart stage drops the writers and reconstructs their state from disk.
This cache replay injects typed transport outcomes and exercises real file I/O.

| Input | Rust behavior |
| --- | --- |
| HTTP failure or 304 | Retain the published rules and file. Report an uncached 304 separately from an ordinary unchanged feed. |
| Same body and same validator | Reuse the compiled rules and leave the cache file intact. |
| Same body and a changed validator | Persist the new validator and reuse the compiled rules. |
| Partially valid body | Publish its usable rules after synchronized replacement. |
| Empty or wholly invalid body | Reject publication and retain B's prior bytes, validator and all of its matched markers while A still updates. |

The last row is a proposed, explicitly tested compatibility difference for
`S04-LISTS-001` and `S04-LISTS-002`. Both original backends replace the prior
file and drop B's rules. The candidate retains the last valid representation
so an empty or unusable download cannot remove active policy. Removing a feed
from configuration is the intended route for explicitly clearing all its
rules. The rule has implementation-side review. The [loopback integration](FEED-PUBLICATION.md) exercises the real Rust
HTTP path. Integrated DNS replay and the slice decision are open. A change to this retention rule or
supported parser input requires repeating the comparison.

A forced rename failure preserved the prior immutable reader snapshot and
removed the staging file. The cache rejects changed metadata or body bytes, an invalid format or a
file exceeding the configured limit. A completed fetch time is
recorded in memory. Restart restores the accepted representation time and
validator from the cache. An attempt that left the representation unchanged
has no durable timestamp. This avoids disk writes for failures and 304s.
A directory-sync error after rename leaves the running snapshot intact and
reports an error. On restart the cache reads whichever complete file the
filesystem retained. Power-loss behavior and non-Linux filesystems remain
unverified.

```sh
cargo +1.99.1 test -p tdns-policy --locked --offline
cargo +1.99.1 clippy -p tdns-policy --all-targets --locked --offline -- -D warnings
```
