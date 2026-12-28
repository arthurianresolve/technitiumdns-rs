# Iterative recovery after rejecting unsolicited ECS

For MI-021, Q043 and `S05-ECS-001`, four fresh Rust daemons resolved
`lab.example.com.` through four loopback authorities. The [collector](../../../tools/reference/capture_iterative_recovery.py)
at `ea623317` used the stock fixture-root daemon built at `e667064a`.
Their complete runtime trees match. Each daemon used its own signed
chain, checked independently with dnspython. Validation ran off, on,
on and off. Neither client nor resolver requested ECS.

| Read | Client | Reply | Peer requests with validation off / on | Answer entries / failure entries |
|---|---|---|---|---|
| Scoped answer from the leaf | 127.0.0.31 | SERVFAIL | 4 / 4 | 0 / 1 |
| During failure retention | 127.0.0.32 | SERVFAIL | 0 / 0 | 0 / 1 |
| After the one-second failure interval | 127.0.0.32 | A 192.0.2.2 and RRSIG | 1 / 8 | 1 / 0 |
| Warm after repair | 127.0.0.31 | A 192.0.2.2 and the same RRSIG | 0 / 0 | 1 / 0 |

The [report](report.json.gz) covers 16 client reads, 16 interleaved local
authority controls and 34 physical upstream exchanges. The first signed
leaf A was `192.0.2.1` with ECS `198.51.100.0/24` and scope 24. After
1,050 ms the leaf returned the new address without ECS. The validating
resolver fetched four DNSKEY and three DS records in addition to the A.
Only the validating path set AD on the repaired and warm answers.
Both returned DO and neither returned ECS. Cache charges stayed positive
and unchanged on warm reads. All flights and waiters drained.

The [original reference](../resolver-iterative-unsolicited-ecs-reference.json)
accepted the scoped address, retained it without scope metadata and served
it to the other client. The original observation ends there. The last two
rows are Rust recovery checks. The earlier [invalid retry](../iterative-cache-boundary/README.md)
continues to cover rejection when the peer repeats the invalid response.
The resource samples above describe the outer cache. The recursor's
internal delegation cache was not inspected.

The separate [S06-REFERRAL-001 child tests](../../../crates/tdnsd/tests/authority/child.rs)
passed twice in fresh loopback namespaces at `72ee1fce`. They check
rejection on the configured child, an unaffected sibling lookup,
view permission and current glue. The equivalent original recovery
schedule, wider route and view combinations, decision coverage and
independent review of `S05-ECS-UNSOLICITED` remain open.

## Reproduction

Use the producer revision, Linux, Rust 1.99.1 and a disposable Python
environment with dnspython 2.9.2 and cryptography 51.0.1. Use a new work
directory. Keys stay in memory and raw DNS packets stay outside Git.

```sh
python3 -B tools/reference/native_stock_build.py "$work/stock" --target "$work/target"
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_iterative_recovery.py "$work/stock" "$work/report.json.gz"
unshare -Urn sh -ec 'ip link set lo up; cargo +1.99.1 test --locked --offline -p tdnsd --test authority -- child:: --test-threads=1'
```

The committed [offline tests](../../../tools/reference/test_iterative_recovery.py)
check the archived producer, client and peer observations, counters,
ownership and shutdown without the signing environment.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest test_iterative_recovery test_iterative_cache_boundary
```
