# Sequential plain retry: DO and cache capability

The comparison uses four retained Technitium processes and eight fresh
Rust processes on Linux. They follow the frozen `S05-FAILURE-001` schedule:
drop the first EDNS query, answer the plain retry with A `192.0.2.29` at
TTL 60, then repeat the client query. Each profile ran twice on pinned
Technitium, the ordinary Rust daemon and a disposable cache observer.
Only client DO changes between profiles. The signing algorithms are not
involved; the peer returns an unsigned A record.

| Client DO | Original reply DO | Rust reply DO | Original cold / warm peer queries | Rust cold / warm peer queries |
| --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 2 / 0 | 2 / 0 |
| 1 | 0 | 1 | 2 / 0 | 2 / 2 |

In the original and Rust cohorts summarized above, all 24 client replies carry
the same A, AD clear and no RRSIG or EDE.
The original clears upstream DO. Rust sets DO on the first attempt and
omits OPT on the retry. Client IDs and upstream correlation are checked.
The DO=1 warm peer-work and response-DO differences require their own
compatibility decision; they are not matches.

[Original observations](original.json) bind three actually loaded pinned
assemblies, the runner overlay, source and raw capture digests. Both DO=0
controls also pass the existing frozen original comparator, establishing
that the disposable runner extension preserves the earlier schedule.
The shared C# runner and legacy checker remain unchanged.

At `68857437`, the [stock](stock-68857437.json) and
[observer](observer-68857437.json) used the [default cache builds](../cache-default-68857437/README.md).
The replay reproduced both rows above and eight cache snapshots. The
[miss counter tests](../retry-and-soa/README.md#plain-retry-misses) separately
distinguish a live plain answer from an expired one and check a late reply
competing with a complete answer.

At `48af38e9`, the [stock](stock-48af38e9.json) and
[observer](observer-48af38e9.json) runs reused the two
[default cache builds](../cache-default-48af38e9/README.md). Eight fresh
Rust processes reproduced the client replies and peer counts above.
The four retained Technitium runs still supply the independent comparison.
The DO=1 differences remain open.

At `d91aae8d`, the [stock](stock-d91aae8d.json) and
[observer](observer-d91aae8d.json) runs used the [default cache builds](../cache-default-d91aae8d/README.md).
Both reproduced the table above. The eight Rust processes ran in separate
loopback namespaces against the same fixture as the four retained original
processes. The [checker](../../../tools/reference/verify_plain_retry.py)
requires identical client outcomes and peer work across the two Rust builds.

The [stock](stock-608c18b5.json) and [observer](observer-608c18b5.json)
runs at `608c18b5` used the [default-feature cache builds](../cache-default-608c18b5/README.md).
Both executables produced identical client and peer outcomes in isolated
loopback namespaces. The earlier [stock](stock.json) and [observer](observer.json)
reports retain their original source and binary checks.

Eight direct cache snapshots show one unscoped, unvalidated, live entry at
TTL 60 with both `need_signatures` and `signatures_requested` false.
DO=0 selects that entry warm. DO=1 publishes another plain result after
refetching and never selects the weak entry as a signature-capable hit.
Each snapshot reconciles reservations, scope count, released flights and
zero retained failures. These are state observations on the production
cache path with a development-only overlay, not heap measurements.

## Current-source replay at `dd38c730`

The current [stock](stock-dd38c730.json) and
[observer](observer-dd38c730.json) use the freshly verified
[default-feature cache builds](../cache-default-72b2ad10/README.md). Four
isolated processes per build repeated the DO=0 and DO=1 profiles. All eight
candidate processes matched the expected client answers and peer work; the
observer recorded eight direct cache snapshots. The original Technitium
captures and their pinned runner are unchanged.

The [collector](../../../tools/reference/capture_plain_retry.py) exposes
`original` and `candidate` commands. Supply the pinned .NET runtime and
reference binary directory to `original`; supply the qualified executable
and `--variant stock` or `--variant observer` to `candidate`. The observer
also requires its disposable checkout via `--observer-source`. Use a new
output directory for every invocation. Raw packets, generated configuration
and reference build output remain outside Git.

`python3 -B tools/reference/verify_plain_retry.py` checks the pinned reports.
`python3 -B -m unittest discover -s tools/reference -p test_plain_retry.py`
checks the exact client flag change and rejects altered observations,
including an invented warm DO=1 hit or cached proof capability. Both run
in the full offline evidence check. Independent review, wider cache
schedules and integrated S05/S06 acceptance remain open.
