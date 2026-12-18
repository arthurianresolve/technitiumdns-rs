# S05-WAITER-CAP: bounded original same-key observation

Status: **two independent original-server processes passed; saturation and
approval remain open**. The [frozen synthetic input](resolver-waiter-cap-inputs.json),
[development-only runner](../../tools/reference/ResolverWaiterCap/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_waiter_cap.sh),
[comparator](../../tools/reference/compare_resolver_waiter_cap.py) and
[normalized report](resolver-waiter-cap-reference.json) hold one UDP forwarder
response for 150 ms while three loopback clients send the same A question.
The network namespaces contained only loopback, with no route to production
DNS infrastructure.

The pair used committed source `510b17b69160a9919f5b00cfe009fe5d9c5c7478`,
SDK 10.0.405 and runtime 10.0.16. Distinct process IDs `215771` and `215804`
used separate network namespaces. The executed runner DLL SHA-256 was
`47b14f3fed8cf29d4b2fcb0f6d810bf7130eb3e7e6172622a551ad7db431789e`;
the report SHA-256 is
`d2c035cee18573d3da2ad289a4d118b80556132c1d3cb008f588753340280002`.
Each process verified the loaded `DnsServerCore`, `TechnitiumLibrary.Net` and
`DnsServerCore.ApplicationCommon` assembly identities and SHA-256 digests
against the pinned S00/S04 reference. The comparator checked exact client
queries, peer request/response, typed client results, source blobs and seven
deliberate mutations. Raw packets, per-process settings and build logs remain
ignored under `.reference/resolver-waiter-cap-runs/run.TEbiox/`.

At the held observation, the original task map contained **one** entry, the
worker queue contained **zero**, all **three** client sockets had no reply,
and the peer had seen **one** request with no additional datagram. After the
held peer returned A `192.0.2.73`, all three clients received that A. A fourth
warm client received the same A, with **zero** later peer requests; the direct
cache count was **one**. Both processes agreed on these normalized values.

This establishes a bounded shared outcome for three same-key callers under
this schedule. It does **not** show when each caller attached to the internal
task, and a socket without a reply could still have been unprocessed until
the peer returned. The original maximum waiter count and its behavior at
saturation were not measured. The Rust [admission review](RESOLVER-ADMISSION.md)
has separate candidate-only queue and waiter-cap regressions; this original
input has not been replayed through the Rust daemon. `S05-WAITER-CAP` remains
pending independent adjudication and current integrated S05 acceptance.

Reproduce in the isolated development environment:

```sh
bash tools/reference/capture_resolver_waiter_cap.sh
python3 -B tools/reference/compare_resolver_waiter_cap.py \
  --report evidence/s05/resolver-waiter-cap-reference.json
```
