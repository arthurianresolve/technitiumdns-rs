# NS-only referral during stale refresh

`S05-STALE-002` / Q027 has an intentional Rust difference. The pinned original
server replaced a usable stale A with an empty NOERROR result after receiving
an NS-only response to its A refresh. The Rust resolver retains the old stale
A and applies its failed-refresh retry policy. This difference remains pending
independent adjudication and matched daemon comparison.

## Pinned original observation

The [synthetic input](resolver-stale-referral-inputs.json) primes
`referral.lab.example.com` with A `192.0.2.1`, TTL 1. Once its fresh cache
entry expires, a loopback-only forwarder answers the refresh with NOERROR,
zero answers, and one `lab.example.com` NS `ns.lab.example.com`, TTL 20. The
original cache was read through `CacheZoneManager.Query` before and after the
refresh. Client and peer packets were retained only under ignored
`.reference/resolver-stale-referral-runs/` directories; the committed
[normalized comparison](resolver-stale-referral-reference.json) contains
the typed outcomes and provenance.

| Observation | Result in each of four independent .NET processes |
| --- | --- |
| Before refresh | Old A was eligible as stale, advertised TTL 30, EDE 3. |
| Refresh peer reply | NS-only NOERROR, no A and no covering SOA. |
| First client after refresh | Empty NOERROR, no authority records, within 3, 6, 3 and 3 ms respectively; each was before the 600 ms stale wait. |
| Direct cache after first client | Empty NOERROR, no records or EDE. |
| Next client | Empty NOERROR within 0 ms; direct cache still empty. |
| Peer work | Exactly two requests total: prime and refresh. No request after the first client through a 1,500 ms worker window and a later 50 ms quiet window. |

The absence of a third peer query and the direct cache observation support
that the next empty result was served from the replacement cache state. The
harness did not observe a private cache mutation call, so that last causal
step is an inference from the public behavior.

The captures used the isolated .NET SDK 10.0.405, runtime 10.0.16, `en-US`
culture, TechnitiumLibrary revision
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, and DnsServer revision
`9c16176002f17d88a255180d2668169411dc39e7`. The comparator checks the
actual loaded SHA-256 digests of `DnsServerCore`, `TechnitiumLibrary.Net`, and
`DnsServerCore.ApplicationCommon` against the pinned S00/S04 manifests. The
normalized report also records source hashes and the built runner digest.
Two complete captures used processes 3736067/3736156 and 3736326/3736378;
their normalized reports were byte-identical with SHA-256
`393fdd379f006f54505d3c95c57479753ee9bdee3e1f8da5a6a2dfb3a8cdc380`.

The [comparator](../../tools/reference/compare_resolver_stale_referral.py)
checks exact client and peer packet bytes, transaction IDs, record section,
TTL, source, direct cache snapshots, timing class, peer counts, and assembly
provenance. Eight cause-specific negative controls were rejected: changed
client outcome, retained stale A, missing peer query, altered NS target,
delayed first reply, extra quiet-window peer work, changed assembly digest,
and reused process identity. The offline unit check also rejects changed
normalized observations and source provenance.

## Rust behavior and open review

The existing
[`s05_stale_002_referral_does_not_erase_old_stale_generation`](../../crates/tdns-resolver/tests/stale_forwarding.rs)
regression exercises an NS-only refresh and requires the old stale A to remain
available to the first and next client. The
[`definitive_unsigned_refresh`](../../crates/tdns-wire/src/datagram.rs)
predicate requires an answer for the requested name or a covering SOA for
NOERROR. The referral supplies neither, so the Rust policy treats it as an
incomplete refresh. This preserves a previously usable answer instead of
replacing it with an empty result that suppresses new peer work. The current
Rust regression uses a different synthetic name and retry timing from the
pinned input. A matched candidate replay and independent review remain open.

## Reproduce

Run from the repository root with the pinned isolated reference build present:

```sh
git fetch origin
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/dev)"
bash tools/reference/capture_resolver_reply.sh --stale-referral
bash tools/reference/capture_resolver_reply.sh --stale-referral
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_compare_resolver_stale_referral.py
```

Each capture starts two separate network-isolated .NET processes. Compare the
`comparison.json` outputs byte for byte. The original broad stale capture was
rerun after adding this mode: its eight trials matched, its four controls
were rejected, and its normalized report still matched the committed
`resolver-stale-reference.json` byte for byte.
