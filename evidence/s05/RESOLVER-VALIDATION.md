# Original resolver DNSSEC validation

For `S05-FORWARD-002` (Q033), a pinned Technitium server accepted UDP requests
on loopback and used its actual conditional forwarder and DNSSEC validator.
Each trial started a new server and a new signed peer in a private, loopback-only
network namespace. The root forwarder zone fixed the route to `127.0.0.12:8854`.
Global validation stayed on while the forwarder record varied validation intent.
Prefetch, stale serving and blocking were disabled. The peer built a synthetic
Ed25519 chain for `.`, `com.`, `example.com.` and `lab.example.com.`. Each peer
generated fresh keys and published its root DS only to the fixture server's
private assembly directory. The server loaded that anchor through its public
loader. [Inputs](resolver-validation-inputs.json) · [Paired reference](resolver-validation-reference.json)

| Peer response and forwarded validation | Cold response | Warm response | Client sets CD on the warm cache | Cold peer queries |
| --- | --- | --- | --- | --- |
| Valid signature and matching DS, on | `NOERROR`, AD set, A and RRSIG, EDE 0 | Same answer and AD, no EDE | Same answer and AD, CD set | 8 |
| Altered leaf signature, on | `SERVFAIL`, AD clear, EDE 0 and 6 | Same failure and EDE | `NOERROR`, AD clear, A and RRSIG, EDE 0 and 6 | 8 |
| Parent signs a DS for a different key, on | `SERVFAIL`, AD clear, EDE 0 and 9 | Same failure and EDE | `NOERROR`, AD clear, A and RRSIG, EDE 0 and 9 | 8 |
| Signed denial of child DS, on | `NOERROR`, AD clear, A, EDE 0 | Same answer, no EDE | Same answer, AD clear, CD set | 7 |
| Altered leaf signature, off | `NOERROR`, AD clear, A, EDE 0 and 33 | Same answer, EDE 33 only | Same answer, EDE 33 only, CD set | 1 |

EDE 0 came from the peer. The original validator emitted EDE 6 for the bad
signature and EDE 9 for the DNSKEY that failed to match the DS. The original
server used EDE 33 (`NegativeTrustAnchor`) for its validation-disabled route.
When validation was enabled, the server's peer requests carried DO and CD.
The disabled route sent only the A question with both clear. The peer traced
the arrival of each query before answering and observed zero new queries for
the two warm phases within their 50 ms observation windows. The two bogus
trials therefore exercise both the cached failure and the unchecked cached
answer.

The capture verified four loaded assembly identities and digests, including
the .NET 6 asset from the pinned Bouncy Castle 2.7.0 package used by the .NET
10 server. A separate incorrect digest for that asset aborted before startup
with `Reference assembly digest mismatch: BouncyCastle.Cryptography`. The
capture excluded `Microsoft.Bcl.Cryptography`. Independent Python decoding
verified the packet headers, original question, answer address and types,
RRSIG covered type and algorithm, OPT and EDE. Raw packets, ephemeral anchors,
timings and DNSSEC signature bytes remain under `.reference/`.

The two sets of server processes `833390, 833441, 833493, 833545, 833600`
and `833656, 833709, 833763, 833818, 833869` agreed on 15 replies and all
peer observations. A clean rerun in processes `836694, 836968, 837082, 837137,
837190` and `837248, 837303, 837361, 837427, 837485` reproduced the normalized
report byte for byte. Both runs rejected a wire AD mutation, a changed EDE
observation, a removed delegation observation and a reused process.

The standalone encrypted Hickory trial distinguishes secure from insecure
proof, but both bogus cases share a typed error and a repeat sends a new
upstream A query. The original returns distinct extended errors and serves
the repeat from its warm cache. Production resolver selection still needs a
reviewed disposition for those differences and the AD compatibility case.
This reference covers the original UDP forwarding path with an isolated trust
anchor. Same-transport encrypted reference and native authority integration
remain open under Q033. [Encrypted candidate trial](RESOLVER-SPIKE.md#signed-forwarding-and-validation-status) · [AD reply capture](RESOLVER-REPLY.md)

```sh
bash tools/reference/capture_resolver_validation.sh
python3 tools/reference/verify_evidence.py
```

Compare `resolver-validation-comparison.json` in the printed capture directory
with the submitted report. To reproduce the digest control, copy the input
JSON and replace `bouncy_castle_sha256` with 64 zeroes. Run the new runner with
that copy in an isolated network namespace using the same arguments as the
capture script. The digest check precedes server startup and emits no packet
observations on failure.
