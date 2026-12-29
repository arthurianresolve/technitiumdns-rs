# HTTP/2 body failure and connection repair — S05-FORWARD-003

The [source-bound native FIN observations](native-doh-fin-43209121/README.md)
record five unpooled Hickory POSTs where pinned Technitium sends four. The
reused-connection repair branch replayed a lookup after HTTP response headers
and incomplete DATA had already arrived. The second interrupted exchange then
returned the same client failure. This was an additional transparent resend,
separate from the configured caller's retry/fallback policy.

`NetError::H2Body` retains its existing connection-health, transport and metrics
classification. The new `can_retry_on_reused_connection` predicate excludes
that response phase from one-shot stale-session repair. The resolver still
marks the connection failed, and a later independent lookup can reconnect.
Closed reused sessions before a response body retain their bounded repair;
fresh-connection failures are not implicitly retried. Other transport error
classes keep the previous behavior.

The direct resolver regression fails with the prior repair guard: its second
lookup succeeds only because the mock observes an unintended repair resend.
With the new guard, the body error reaches the caller, no replacement connection
is opened for that lookup, and a third independent query reconnects successfully.
The two existing stale-reuse and fresh-failure controls also pass. The focused
workspace tests retain origin-port/SNI separation, body error classifications,
HTTP age and URI/trust cache partitioning.

Standalone tests now use the same local Hickory forks instead of registry
copies. Their restored [supplier test helper](../../vendor/hickory-net/test-support/README.md)
comes from the pinned upstream commit, with a typed AAAA builder for synthetic
dual-stack answers. Twenty-one controlled pool tests pass, with one pre-existing
public-network test ignored. The TCP A/AAAA reuse case now observes two queries
on one mock connection rather than requiring a public resolver. The workspace
lockfile and normal dependency declarations are unchanged, and the helper is
absent from the daemon's normal dependency graph. The standalone H2 lock is
aligned with the workspace's already-used 0.4.21.

The offline native comparator can reuse an explicitly identified frozen original
producer. It requires the reference manifest to retain that producer and every
captured input digest to match both the original and candidate source commits.
This permits a candidate-only replay without regenerating expected results or
relabelling original process runs. Historical same-producer reports retain
their existing checks. The [reused-original cohort](native-doh-fin-1e94fd09/README.md) and its corruption
controls now pass. The [fresh merged-input cohort](native-doh-fin-7547fce7/README.md)
records four new originals and eight new Rust processes after a shared helper
changed on `dev`. Both corrected cohorts show four POSTs and one FIN, with zero
client reply differences. The original DO-bit mismatch remains open.

The [current integration record](../material-improvements/doh-body-integration-7547fce7.json)
records 1,312 passing workspace tests, 134 passing forwarding tests and successful
Clippy/formatting/local plan checks. Eleven obsolete FIN fixture expectations
were corrected without removing scenarios. Broader integration qualification
and independent disposition remain pending. The earlier five-POST observation remains frozen. Upstream DO behavior,
other close/write boundaries, HTTP/3 body attribution, measured decision coverage
and independent disposition remain separate. The changed response-phase
predicate and repair guard are visible in the critical decision inventory;
functional tests do not confer MC/DC credit.
