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
folders. The empty and invalid responses establish the reference difference
addressed by the Rust last-valid policy. The [Rust publication record](FEED-PUBLICATION.md)
covers the cache and HTTP integration. The [daemon replay](CORE-DAEMON.md) covers
core DNS responses. Q022 remains open for integrated Advanced Blocking answers
and final review. The [parser replay](LIST-PARSING.md) covers the
separate parser and membership gate.
