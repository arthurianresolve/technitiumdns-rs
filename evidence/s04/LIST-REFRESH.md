# Q022 original partial refresh and restart

Codex reviewed the controlled `S04-LISTS-001` reference on 2026-12-15 UTC.
Each capture used a loopback-only kernel namespace, a separate HTTP peer,
a pinned original refresh process and a fresh original restart process.
The [comparison](list-refresh-reference.json) records 42 matching states
and 57 HTTP exchanges per capture. The [input schedule](list-refresh-inputs.json)
keeps A's change independent of B's response. Each state includes both cache
files, conditional-request observations and per-feed attribution for the
listed DNS names. Core membership also agrees with the original blocking-zone
query. Advanced Blocking observations come from its two app list instances.

| B response during A's update | Reviewed reference behavior |
| --- | --- |
| 304 | Both backends retained B's prior bytes, mtime and rules. They sent the cached mtime as `If-Modified-Since`. |
| 200 with identical bytes | Both digests stayed the same. Both mtimes advanced to the new `Last-Modified` header. The Advanced Blocking update reported a download. |
| HTTP 503 with a cached file | Both kept B's prior bytes, mtime and rules. At restart each recovered B from disk. |
| HTTP 503 without a cached file | Neither produced a B file or rule. The Advanced Blocking app retried B at restart and recorded another failure. Core restored its changed A rules without a startup request to B. |
| 200 empty or wholly invalid | Both replaced B's prior cached bytes, published no B rules and recovered that state after restart. A's attribution for the shared marker remained active. |
| 200 partially valid | Both published B's valid Adblock marker. The core also published the plain-name entry. Both recovered their respective matches after restart. |

The original core advanced its aggregate check time while A updated and
restored the persisted value within the nearest-millisecond format bound.
The first comparator rejected exact timestamp equality after restart. The
pinned storage codec writes whole milliseconds. The corrected bound reflects
its rounding and rejects a one-millisecond shift. Independent peer records
establish per-feed request activity. No original per-feed check timestamp was
observed apart from those requests. The comparator also rejected a reused
process and removal of B's attribution while A preserved the aggregate answer.
[Pinned timestamp codec](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.IO/StreamExtensions.cs#L129-L157)

```sh
tools/reference/capture_policy_lists.sh --refresh
cmp evidence/s04/list-refresh-reference.json .reference/policy-list-runs/run.XXXXXX/refresh-comparison.json
```

The reviewed process pairs were 290916/291066 and 291223/291377. HTTP, raw logs,
absolute check times and original config files remain in the ignored run
folders. Processes 547808/547963 and 548123/548281 reproduced the same 42
states and 57 HTTP exchanges per capture. The empty and invalid responses
establish the reference difference
addressed by the Rust last-valid policy. The [Rust publication record](FEED-PUBLICATION.md)
covers the cache and HTTP integration. The [parser replay](LIST-PARSING.md)
covers the separate parser and membership cases.

## Q022 review

[Q022 revision 3](REVIEW-02.md#q022-retention) rechecks this decision.
The [per-feed check time](REVIEW-02.md#q022-check-time) remains unverified.

Codex reviewed Q022 r2 on 2026-12-16 UTC for the controlled S04 core and
Advanced Blocking scope. The Rust revision was
`44022b536c8e77e9e7ea7137b366ae89198fd3d2` on Linux x86_64 with Rust 1.99.1
and default features. The lockfile SHA-256 is
`99ffa34898b2638b92de61341372cbf0867d9e458be783710e0ea2c87c58570f`. The
live tests replayed all 42 reference states using real HTTP and UDP on
loopback. Each state checked both persisted feed digests and validators and
the seven DNS markers. The Advanced Blocking test verified the winning
group and source and used the A-only and B-only groups to observe each feed
independently when both matched. The core reply reported both matching
sources. The next HTTP request confirmed B's validator after publication
or rejection. The [cache replay](LIST-CACHE.md) independently checks
the in-memory check times at the cache boundary.

The implementation-side review approves the following differences for
`S04-LISTS-001` and `S04-LISTS-002`.

- For an empty or wholly invalid HTTP 200, Rust keeps B's last valid rules,
  digest and validator while A updates. This limits unintended policy removal
  during an unusable download. The original drops B's rules in both backends.
- With no B cache, the Rust daemon attempts one B fetch at startup in the
  observed interval in both modes. The original Advanced Blocking app also
  attempts B. The original core restore shows zero B requests in its
  recorded startup window. Rust retries a missing feed so it can recover
  before the ordinary refresh interval. Both Rust modes preserved A and
  served no B rules after the failed retry.

After a warm restart there were zero HTTP requests during the DNS checks
and the following 150 ms observation window. The cold B retry was observed
on the same HTTP peer. Q022 is resolved for these inputs. Reopen the review
if parser acceptance, last-valid retention, cache identity or startup
scheduling changes. Per-feed wall-clock check times are unobserved in the
original, and the live Rust daemon test does not expose a check clock.

```sh
cargo +1.99.1 test -p tdnsd --test blocking q022 --locked --offline
cargo +1.99.1 test -p tdns-policy --test refresh q022 --locked --offline
python3 tools/reference/verify_evidence.py
```
