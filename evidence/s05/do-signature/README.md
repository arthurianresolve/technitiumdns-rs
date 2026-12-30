# DO, signatures and signed-negative integration

The VM108 captures record the response DO bit omitted from the historical
iterative reports. The legacy packet checker remains unchanged: its caller
already supplies the expected DO value. This closes an evidence-record gap.
Every comparison below retains the original frozen answer fields and reports
the Rust differences separately. No deviation has independent approval.

## Does the upstream DO difference indicate a failure?

The [native FIN comparison](../native-doh-fin-040f5988/comparison.json)
shows an intentional difference in how the two resolvers request records.
The DNSSEC OK bit (DO) asks for DNSSEC data. The authenticated data bit
(AD) reports whether the resolver considers the answer authentic.
[RFC 4035 §3.2.1](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.1)
requires a security-aware recursive resolver to set DO upstream even for
a DO-clear client, and to filter unsolicited DNSSEC records on the way back.

Both FIN configurations disabled validation. The pinned Technitium client
selects DO according to validation in `DnsClient.cs` at `e977ca5c`
(`InternalCachedResolveQueryAsync` and `ResolveAsync`). Rust's
[backend](../../../crates/tdns-resolver/src/backend.rs) requests signatures
on the ordinary route. Its [reply renderer](../../../crates/tdns-resolver/src/reply.rs)
filters records for each caller. In both TLS versions, the original sent four
DO-clear requests per run and each Rust mode sent four DO-set requests.
All 84 client observations agreed, including the expected failure after an
incomplete response, the warm failure, recovery and refetch. This unsigned
test alone cannot establish validation behavior.

The [first signed run](native-b142287c-a.json) and [repeat](native-b142287c-b.json)
cover conditional DoT and DoH/2 with DO-set clients. With validation enabled,
valid signed answers carried AD. Altered signatures and wrong delegation keys
produced SERVFAIL with AD clear on checked reads, including after a
checking-disabled read. With target validation disabled, Rust returned the
supplied altered signature alongside the address while the
[original](original.json) returned only the address. Both kept AD clear.
Warm reads added no peer requests. The [mixed-client regressions](../../../crates/tdns-resolver/src/native/do_tests.rs)
also verify both client orders and isolate the plain retry without EDNS.

No validation or recovery failure was observed in these cases. Requesting
signatures can increase response size, and a client asking for signatures
can see a different answer when validation is off. Keep `S05-UPSTREAM-DO`
and `S05-DO-UNVALIDATED-RRSIG` pending independent review. This comparison
does not cover signed DoQ or DNSCrypt forwarding.

## Replay at `c1ee97d7`

The native runs ([A](native-c1ee97d7-a.json), [B](native-c1ee97d7-b.json)) and
signed-negative runs ([A](negative-c1ee97d7-a.json), [B](negative-c1ee97d7-b.json))
used the [policy build](../pq-dnssec-policy-c1ee97d.json). The verifier
checked 84 processes including the original controls. The
[multi-EDE replay](../multi-ede-cache-c1ee97d7.json) also passed in two
stock and two instrumented processes. These checks retain the frozen
original observations and the separate Rust result for each difference.

## Replay after the signature-expiry correction

At `a7330b6f` the [first native run](native-a7330b6f-a.json) and
[repeat](native-a7330b6f-b.json) used 36 fresh Rust processes. The
[first negative run](negative-a7330b6f-a.json) and [repeat](negative-a7330b6f-b.json)
used 12 more. The [policy replay](../pq-dnssec-policy-a7330b6.json)
identifies the fixture-root daemon and signing peer. The checker retains
the original controls and pins the [previous replay](../RUNTIME-REPLAY-D91AAE8D.md#cache-and-signed-route-comparisons)
separately.

For `S05-MULTI-EDE-BOUND`, two ordinary daemons and two instrumented
daemons each returned a [41,136-byte SERVFAIL](../multi-ede-cache-a7330b6f.json)
with extended DNS errors 23, 22 and 13 in order. Both observers recorded
zero retained entries and bytes at each of four checkpoints. The shared
lookup was absent after release.

An initial instrumentation command targeted the producer checkout.
The signed-route source check rejected the incomplete repeat, and the
multi-EDE collector rejected the uninstrumented observer before trials.
We restored the producer, applied the probe in a separate checkout and
repeated both campaigns in full. Neither initial attempt contributed data.

## Original and Rust observations

The [original pair](original.json) records 36 fresh pinned Technitium
processes and 108 replies across iterative resolution and conditional DoT
and DoH/2 forwarding. Every client query sets DO. Each run binds the actually loaded assemblies, runner,
signing peer, inputs, anchor and raw capture digests. Both repetitions agree.

These conditional captures keep global validation enabled while varying
the selected forwarder's validation setting. The iterative captures vary
global validation itself.

| Route and validation | Original response DO | Rust response DO | Nonvalidating signed answer | Cold peer requests, original / Rust |
| --- | --- | --- | --- | --- |
| Iterative, off | 0 | 1 | Original A; Rust A and RRSIG | 5 / 4 |
| Iterative, on | 1 | 1 | Validation applies | 9 / 11; insecure delegation 8 / 11 |
| Conditional DoT and DoH/2, target off; global on | 1 | 1 | Original A; Rust A and RRSIG | 1 / 1 |
| Conditional DoT and DoH/2, target on; global on | 1 | 1 | Validation applies | 8 / 8; insecure delegation 7 / 8 |

The nonvalidating encrypted case uses the altered-signature fixture. The
iterative suite additionally covers valid signatures and a wrong delegation
key. Unsigned insecure-delegation data remains A alone in both implementations.
For validating routes, valid data has AD, invalid data fails checked reads,
and CD inspection preserves the independently recorded fields. All warm and
CD reads make zero additional peer requests.

The [Rust first run](native-a7330b6f-a.json) and [repeat](native-a7330b6f-b.json) each use 18
fresh daemons with the fixture-root feature. Every process also answers a
local authoritative A query and a no-EDNS control. Together they record 144
DO replies, 36 no-EDNS replies and 36 authoritative controls. The executable
and peer match the [locked `a7330b6f` test build](../pq-dnssec-policy-a7330b6.json).
The [earlier signed](native-a.json) and [negative](negative-a.json) runs
and their repetitions retain their own source and digest checks. The new
runs reproduce all typed replies and peer observations.

Each encrypted process used one authenticated connection for its observed
work. This is a fixed-schedule connection count, not disconnect, cancellation
or load qualification. The encrypted peer does not record question names or
RD, so those fields are not claimed. DNSCrypt and DoQ are outside this capture.

The [later default-forwarder comparison](../native-zero-coexistence/README.md#matching-pinned-original)
measures original response DO=0 when global validation is disabled, with
no returned RRSIG. These conditional captures retain response DO=1 with
global validation still enabled.
Rust preserves client DO in both configurations. Keep the route and global
validation setting explicit when reviewing these observations.

## Exact signed-negative schedules with local authority

The [first negative replay](negative-a7330b6f-a.json) and [repeat](negative-a7330b6f-b.json)
each run the four frozen signed-negative scenarios and both contradictory
NSEC controls in six fresh daemons. Every daemon first answers a local
authoritative query. The 48 resolver replies preserve the valid denial,
checked failure, CD inspection and checked-after-CD assertions. Cold peer
counts are 8/10/8/11 for the four ordinary cases and 8 for each semantic
control; subsequent reads add no peer requests.

The semantic controls retain the intentional difference: Rust rejects the
first checked contradictory denial with SERVFAIL, AD clear and EDE 12. The
original first reply carried AD on NOERROR or NXDOMAIN. Rust CD inspection
returns the signed records with AD clear and EDE 6. This completes the exact
schedule's authority-integrated replay. The [signed scoped UDP follow-up](../signed-zero-denial/README.md)
separately covers both ECS families and validation settings. Independent
S05/S06 acceptance and other route/view combinations remain open.

## Reproduction and verification

[Original collector](../../../tools/reference/capture_original_do.py) builds
the development-only runner against the pinned reference binaries, then
captures each trial twice in fresh loopback-only namespaces. Raw captures,
keys and private configuration remain outside Git. The published observations
are synthetic, normalized records; signature bytes and clocks are not treated
as stable comparison fields.

Run the [native collector](../../../tools/reference/replay_do_signature.py)
and [negative collector](../../../tools/reference/replay_negative_integrated.py)
twice each in fresh loopback-only namespaces, supplying the qualified daemon
and signing-peer binaries. The reports bind the collector revision separately
from runtime objects and executable identity.

`python3 -B tools/reference/verify_do_signature.py` checks all 84 original
and Rust process identities, fixture fields, DO, signatures, peer work,
authenticated connections, loaded assemblies and source/build bindings.
`python3 -B -m unittest discover -s tools/reference -p test_do_signature.py`
rejects missing reply fields, archived build substitution and altered outcomes. Both checks
are included in the full offline evidence verification.
