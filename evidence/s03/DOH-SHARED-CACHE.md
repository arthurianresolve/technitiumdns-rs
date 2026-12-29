# S03 DoH responses and shared cache policy across client views

The transport regression
[`s03_doh_no_store_prevents_shared_cache_reuse_across_client_views`](../../crates/tdns-transport/tests/encrypted.rs)
uses the same DoH/2 GET URI and DNS query from clients bound to
`127.0.0.1` and `127.0.0.2`. The controlled handler models two client-selected
views: the first returns NOERROR and the second returns DNS RCODE REFUSED.
Both HTTP responses are 200 with the expected DNS media type and length.

A URL-keyed shared-cache model stores a response unless it carries
`Cache-Control: no-store`. The test observes that both responses carry
`no-store`, both requests reach the view-specific handler, the cache has zero
hits and no response enters the shared cache. Removing the no-store policy
causes the first view's answer to be reused for the second URI and fails the
response assertion.

This verifies the HTTP response policy at the transport boundary for a
successful DNS reply and a DNS REFUSED reply. It does not measure a deployed
intermediary or daemon configuration with production view selection. The
pinned original observations still show that Technitium omitted Cache-Control
on four DoH/2 and DoH/3 refusal replies; the deviation remains pending
independent review.

## Verification

```sh
cargo +1.99.1 test --locked -p tdns-transport --test encrypted \
  s03_doh_no_store_prevents_shared_cache_reuse_across_client_views -- --exact
cargo +1.99.1 test --locked -p tdns-transport --test encrypted
```

Both commands passed on the candidate used for this record.
