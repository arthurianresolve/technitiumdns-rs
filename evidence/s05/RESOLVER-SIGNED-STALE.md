# Original resolver signed stale refresh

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

The capture covers intact prior signatures, one successful refresh and
validation failure before and after the cache wait. S05 still needs the Rust
replay through the validating adapter and stale worker, including a policy
for signature expiry while an RRset stays eligible for stale use.

```sh
bash tools/reference/capture_resolver_validation.sh --stale
python3 tools/reference/verify_evidence.py
```
