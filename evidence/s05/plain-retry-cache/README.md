# Sequential plain retry: DO and cache capability

Twelve fresh VM108 processes repeat the frozen `S05-FAILURE-001` schedule:
drop the first EDNS query, answer the plain retry with A `192.0.2.29` at
TTL 60, then repeat the client query. Each profile runs twice on pinned
Technitium, the ordinary Rust daemon and a disposable cache observer.
Only client DO changes between profiles. The signing algorithms are not
involved; the peer returns an unsigned A record.

| Client DO | Original reply DO | Rust reply DO | Original cold / warm peer queries | Rust cold / warm peer queries |
| --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 2 / 0 | 2 / 0 |
| 1 | 0 | 1 | 2 / 0 | 2 / 2 |

All 24 client replies carry the same A, AD clear and no RRSIG or EDE.
The original clears upstream DO. Rust sets DO on the first attempt and
omits OPT on the retry. Client IDs and upstream correlation are checked.
The DO=1 warm peer-work and response-DO differences require their own
compatibility decision; they are not matches.

[Original observations](original.json) bind three actually loaded pinned
assemblies, the runner overlay, source and raw capture digests. Both DO=0
controls also pass the existing frozen original comparator, establishing
that the disposable runner extension preserves the earlier schedule.
The shared C# runner and legacy checker remain unchanged.

[Stock observations](stock.json) and [observer observations](observer.json)
use the qualified default-feature binaries from the
[direct-cache replay](../cache-state/README.md). Their complete runtime
objects match current `dev`. Both executables produce identical client
and peer outcomes. Every trial runs in a fresh loopback-only namespace.

Eight direct cache snapshots show one unscoped, unvalidated, live entry at
TTL 60 with both `need_signatures` and `signatures_requested` false.
DO=0 selects that entry warm. DO=1 publishes another plain result after
refetching and never selects the weak entry as a signature-capable hit.
Each snapshot reconciles reservations, scope count, released flights and
zero retained failures. These are state observations on the production
cache path with a development-only overlay, not heap measurements.

The [collector](../../../tools/reference/capture_plain_retry.py) exposes
`original` and `candidate` commands. Supply the pinned .NET runtime and
reference binary directory to `original`; supply the qualified executable
and `--variant stock` or `--variant observer` to `candidate`. The observer
also requires its disposable checkout via `--observer-source`. Use a new
output directory for every invocation. Raw packets, generated configuration
and reference build output remain outside Git.

`python3 -B tools/reference/verify_plain_retry.py` checks the three reports.
`python3 -B -m unittest discover -s tools/reference -p test_plain_retry.py`
checks the exact client flag change and rejects ten altered observations,
including an invented warm DO=1 hit or cached proof capability. Both run
in the full offline evidence check. Independent review, wider cache
schedules and integrated S05/S06 acceptance remain open.
