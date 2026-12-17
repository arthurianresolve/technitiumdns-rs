# Original resolver signed stale refresh

> Historical observations. The [S05 exit review](EXIT.md) records the subsequent daemon results and remaining limits.

For `S05-STALE-001` and `S05-STALE-002` (Q027), a development-only Technitium
server used its UDP conditional forwarder and DNSSEC validator in a private
loopback namespace. The synthetic peer used one Ed25519 chain for both the
initial A RRset at `192.0.2.1` and the replacement at `192.0.2.2`. The runner
loaded a fresh synthetic root trust anchor and checked four loaded assembly
digests. The peer signed the initial RRset with a one-second TTL and the
replacement with a 20-second TTL. In the two bogus-refresh controls it
altered one byte of the replacement signature. [Inputs](resolver-signed-stale-inputs.json) · [Paired reference](resolver-signed-stale-reference.json)

The cache observer waited for the initial `Secure` A record to leave the
fresh cache and confirmed that it remained eligible for stale use. The peer
observed and held the first refresh A request. In late cases the client
received its first reply before the runner released the peer. In the early
case the runner released the peer on observing the request. The short wait
was 750 ms, the stale window was 20 seconds, the stale answer TTL was 30
seconds and the failed-refresh expiry reset was 10 seconds. Signature validity
extended beyond these cache times.

| Refresh | First client reply | Cache after the refresh and two subsequent replies |
| --- | --- | --- |
| Late, valid signature | Old A and original RRSIG, TTL 30, AD set, EDE 3 | New A and replacement RRSIG, TTL 20, AD set, no EDE. Fresh secure record. |
| Early, altered signature | Old A and original RRSIG, TTL 10, AD set, EDE 3 | Original secure record and RRSIG, TTL 10, AD set, EDE 3. Expiry reset was set. |
| Late, altered signature | Old A and original RRSIG, TTL 30, AD set, EDE 3 | Original secure record and RRSIG, TTL 10, AD set, EDE 3. Expiry reset was set. |

Every stale EDE 3 carried `lab.example.com RRSIG IN`. The two next reads
used CD clear and CD set. Their answers, TTLs and AD agreed, and the reply CD
matched the request. The original validator made eight peer requests for the
cold lookup. It made exactly one more A request to refresh, reusing the
cached chain. Each next read observed zero additional requests through a
50 ms quiet window. The elapsed time records remain in the raw capture.

Independent decoding checked the wire AD and CD bits, question, address,
TTL, RRSIG signer and original TTL, plus EDE. Comparing raw signatures
within each process distinguishes retained signatures from the replacement.
The submitted record stores the resulting generation and metadata.
Processes `877664`, `877719`, `877785` and `877839`, `877893`, `877946`
matched. Processes `879181`, `879379`, `879612` and `879893`, `880259`,
`880397` reproduced the comparison byte for byte. The verifier rejected loss
of the refreshed answer, a changed AD bit, a changed stale signature, a
hidden expiry reset and reuse of a process.

## Rust replay and signature expiry

The standalone Rust profile used the same signed loopback workload and the
pinned Hickory validator. It disabled the adapter response cache and sent the
validator's secure A and covering RRSIG through the bounded stale worker.
All 12 client replies matched the original's address, RCODE, AD, CD, TTL,
RRSIG generation and EDE. With CD set, the next read exercised the same
already validated cache entry. Upstream validation-disabled routing has its
own [validation trial](RESOLVER-VALIDATION.md).

The worker published the new signed generation on valid refresh and retained
the old generation with a separate retry deadline after validation failure.
The late refreshes kept an active worker after the caller received stale
data. Hickory's eight prime requests used a different delegation order and
sent upstream CD clear. It reread the child DNSKEY on refresh. Early failure
used two peer requests including one A. The held cases used four including
three A attempts. The original used one A request per refresh and sent
upstream CD set. Both observed zero requests on the final reads.

A Rust-only control advanced the cache clock to the original signature's
expiry while the record was still inside the stale window. The worker
evicted it, waited beyond the short wait for the fresh signed replacement,
then served that replacement from cache. Cache publication, reads and wire
finalization bound authenticated TTL by the remaining signature lifetime. A unit test
covers the inception and expiration boundaries across serial-number wrap.
Offline comparator regressions reject a lost AD bit, an expired signature
served as stale data and a falsely reported warm peer request.
[Candidate observations](resolver-spike-signed-stale.json) · [RFC 4035 §5.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3)

Q027 remains open for review of the signature-expiry policy and the measured
upstream differences. The matched wire results cover authenticated A RRsets
in the standalone forwarding probe.

## Nondefault failed-refresh interval, 17 December 2026

The follow-up [input](resolver-signed-stale-retry-inputs.json) changed only the
first client ID from 23800 to 23900 and the failed-refresh expiry reset from
10 to 15 seconds. The original source heads and four loaded assembly digests
were rechecked by the capture runner. The [normalized reference](resolver-signed-stale-retry-reference.json)
records six independent server processes: 2625637, 2625696, 2625751 and
2625810, 2625872, 2625928. All three scenarios matched across process sets;
the five comparator negative controls were rejected. The input and result
SHA-256 digests are respectively `57a5346428d6dd475e34dae0cb9eada76aab22d075ba0c0c2fed1983915efb6d`
and `87e5529e213d2883ee1caf1ce97001391a4c4087ef9ff23fb3437523bc4e2d12`.

The valid late refresh still returned the old signed answer at TTL 30 and
published the replacement at TTL 20. Both bogus refreshes retained the old
signed answer with TTL 15 after failure; the early first reply also carried
TTL 15, while the late first reply carried TTL 30. AD, CD, RRSIG generation,
EDE and peer query counts matched the 10-second run. The current decoder
records `dnssec_ok: true` for each reply; the older frozen report omitted this
field. A fresh default capture matched every older field. Offline verification
checks the exact pairwise difference, rather than deriving the original
expectation from the Rust replay.

An initial 5-second input failed before a DNS query: the pinned original
setter raised `ArgumentOutOfRangeException` because it requires 10–900
seconds. Its failed raw run remains ignored at
`.reference/resolver-signed-stale-retry-runs/run.DVoKjt`. Rust currently
accepts 1–300 seconds. This configuration-bound difference needs a separate
review; it is not evidence that the original answered a 5-second query.

The 15-second input then passed twice through `replay_daemon_dnssec.py`, each
time in a new network namespace. The native daemon matched all twelve client
replies across the three scenarios, including the 15-second failed-refresh
TTL and warm reads. Upstream peer counts remain separately reported because
Hickory's validation path sends different queries. The second raw replay is
ignored at `.reference/resolver-signed-stale-retry-runs/daemon-replay-b.stdout`.
This narrows Q027 but does not close it: signed AAAA original behavior,
independent review and broader integrated acceptance remain outstanding.

```sh
bash tools/reference/capture_resolver_validation.sh --stale
bash tools/reference/capture_resolver_validation.sh --stale-retry
bash tools/resolver-spike/run.sh --signed-stale
python3 tools/reference/verify_evidence.py
```
