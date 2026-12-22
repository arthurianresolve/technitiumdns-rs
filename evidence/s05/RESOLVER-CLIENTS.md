# S05 client validation and backend decision

> Historical observations. The [S05 exit review](EXIT.md) records the subsequent daemon results and remaining limits.

## Decision for implementation

Use the unmodified Hickory 0.26.4 Recursor for iterative lookups and its Resolver for forwarding behind a project-owned adapter. Keep final reply selection, view and route identity, failure caching, admission and deadlines in the project. Reject the unwrapped APIs as a client contract. They lose information needed to implement CD and distinguish validation failures. Keep the mock as a control. No custom iteration, fork, replacement cryptography or runtime dependency on Technitium is needed for these cases.

This decision selected components for the tested functionality. The subsequent [daemon integration](RESOLVER-SERVICE.md) adds opt-in recursion. S05 remains open. In particular, do not install the one-question trial cache as a daemon cache. The live trial [injects the adapter](../../tools/resolver-spike/src/validation_trials/client/dispatcher.rs) into the workspace dispatcher. It admits one synthetic IN A question and preconfigured loopback routes. The separate [worker and cache trials](RESOLVER-SPIKE.md#worker-owned-lookup-and-admission) measure shared slots, cancellation, caller deadlines, retained refresh, retry behaviour, negative expiry and local answers. See the daemon integration review for the combined checks and remaining differences.

## Independent original

The [runner](../../tools/reference/ResolverValidation/Program.cs) loads private root hints and an ephemeral trust anchor. It uses the pinned [server](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs) and [recursive client](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs). The iterative path creates no forwarder. The synthetic authority supplies signed referrals, glue, DNSKEYs and a signed denial of DS for an unsigned child. Each trial starts a fresh process, cache, signing keys and network namespace. The only interface is loopback. Technitium uses documentation addresses assigned to that interface. The candidate binds distinct loopback addresses. Compare sockets by role.

The [failed run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49783738082) exposed a missing minimized A referral for `com.`. A successful process exit by itself provided no evidence of recursion. The [corrected capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49785570405) requires the signed positive control and exact destinations, client packets and counts in all eight trials, twice. Four mutation controls change AD, change EDE, remove a delegation observation and reuse a process. The [paired rerun](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49787482314) also reproduced the reviewed original after sharing the signed referral implementation with the candidate.

[Iterative inputs](resolver-iterative-inputs.json) · [Original observations](resolver-iterative-reference.json) · [Original verifier](../../tools/reference/compare_resolver_iterative.py) · [Forwarding reference](RESOLVER-VALIDATION.md)

## Client results

The [unwrapped baseline](resolver-forwarded-validation-gap.json) records lost EDE detail, changed upstream CD, repeated failed lookups and a separate bypass lookup. It remains unchanged. The [connection provider](../../tools/resolver-spike/src/adapter/validation_context.rs) observes the question's terminal response, DS and DNSKEY before conversion into resolver errors. Hickory determines trust. Only after a bogus result does a complete, supported, nonmatching set of DS and DNSKEY records select EDE 9. Missing or inconclusive evidence cannot upgrade trust. Failure entries are scoped to one partition and capped at five seconds in this trial. This cap is an implementation choice. The original observation window does not establish a five-second lifetime.

The [dispatcher replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49788042706) checks the conditional route, the global and per-rule validation settings, and the plain-client controls. The [independent decoder](../../tools/reference/compare_resolver_clients.py) checks 24 iterative and 15 forwarded UDP client replies per run. It checks request bytes, ID, question, flags, response status, answer owner, class, address, covered type, algorithm, OPT negotiation and ordered EDE codes and text. TTL must be positive and within the synthetic lifetime. Fresh keys, signatures and exact TTL countdowns are not compared byte for byte. No scenario label or expected response enters the adapter.

| Signed tree or mode | Checked response | Checking disabled | Cold requests, original / Rust |
| --- | --- | --- | --- |
| Iterative, signed | Authenticated A and RRSIG | Same, CD set | 9 / 11 |
| Iterative, altered signature | SERVFAIL, EDE 0 and 6 | Unauthenticated A and RRSIG with both errors | 9 / 11 |
| Iterative, wrong delegation key | SERVFAIL, EDE 0 and 9 | Unauthenticated A and RRSIG with both errors | 9 / 11 |
| Iterative, signed denial of DS | Unauthenticated A | Same, CD set | 8 / 11 |
| Iterative, validation disabled, four cases | Unauthenticated A | Same, CD set | 5 / 4 |
| Forwarded, signed or either validation error | Same decisions as iterative | Same checked or unchecked selection | 8 / 8 |
| Forwarded, signed denial of DS | Unauthenticated A | Same, CD set | 7 / 9 |
| Forwarded, validation disabled on the rule | Unauthenticated A, EDE 33 retained | Same, CD set | 1 / 1 |

All warm and checking-disabled reads added zero peer requests in the observed windows. The client outcomes match for these inputs. Upstream behaviour differs. Technitium primes the root and minimizes with A queries. Hickory uses NS and separate DS lookups. The forwarder also issues extra requests for the unsigned delegation. Count those requests in work budgets. These results establish no general speed advantage.

Q009 is exercised before every cold lookup. With RD clear, permission denied, or both, the dispatcher must return REFUSED with zero resolver entries and no peer event through the observation window. With both conditions satisfied, it must enter the resolver and reach the intended peer.

See the [Q010 dispatcher review](RESOLVER-VIEWS.md#dispatcher-review) for simultaneous view misses, route changes and independent validation state.

## Limits and replay

Keep the original signed-stale expiry control and the separation between failed and authenticated data. A checking-disabled read must leave subsequent checked responses unchanged. Retry counts, capture timing and internal policy differences must remain visible. Review [stale recovery](RESOLVER-SIGNED-STALE.md), [disconnect behaviour](RESOLVER-SHARING.md) and [view observations](RESOLVER-VIEWS.md) independently.

S05 still requires bounded service integration, admission under load, cancellation and late refresh behaviour, encrypted routing and source reuse through that service. The new comparison covers UDP and the stated A queries. It does not establish parity for arbitrary zones, negative validation, CNAME chains, mixed authority records, other algorithms or encrypted clients. Decision coverage for the new sites is unmeasured.

Run from the repository root on Linux. Only reference reproduction requires .NET and the isolated namespace setup in the capture script. The offline verifier consumes the reviewed records. The Rust probe generates fresh keys and compares each run independently.

```sh
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 fetch --locked --manifest-path tools/resolver-spike/Cargo.toml
bash tools/resolver-spike/run.sh --client-validation
bash tools/reference/bootstrap.sh
bash tools/reference/capture_resolver_iterative.sh
```

## Deliberate differences

The original [reply-only experiment](RESOLVER-REPLY.md) sets AD on a secure answer even for clients that set neither AD nor DO. The Rust adapter requires a secure proof and an AD or DO request, following [RFC 6840 section 5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8). A plain client receives no OPT or RRSIG. CD can retrieve the unchecked data for that request only. The next checked reply must still fail validation. These additional controls are separate from the 39 matched DNSSEC exchanges.

For authenticated data, require both a live TTL and a signature inside its validity window, including on cache reads. Do not retain AD past signature expiry to reproduce a stale answer. Treat the observed difference in [signed stale recovery](RESOLVER-SIGNED-STALE.md) as a separate review item until exercised in the integrated worker.

## Fresh cache prefetch

The [first capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49790980364) timed out waiting for an upstream request. Its nine-second TTL and trigger were below the pinned server's [ten-second cache minimum](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L43). The [sixty-second control](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49791733598) passed. The [nine-second replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49792098354) retained the original inputs and deadline. It set the minimum to zero for this capture only. Two independent processes agreed on [all seven replies](resolver-prefetch-reference.json).

| Phase | Client answer | New upstream requests |
| --- | --- | --- |
| Empty cache | 192.0.2.1, TTL 9 | 1 |
| Prefetch disabled | 192.0.2.1, TTL 9 | 0 |
| Eligibility 10, trigger 9 | 192.0.2.1, TTL 9 | 0 |
| Eligibility 9, trigger 1 | 192.0.2.1, TTL 9 | 0 |
| Eligibility 9, trigger 9 | 192.0.2.1, TTL 9 | 1 |
| Second client while refresh is held | 192.0.2.1, TTL 9 | 0 |
| After upstream release | 192.0.2.2, TTL 60 | 0 |

The [paired Rust run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49792469044) matched the seven replies and two upstream requests twice. The [replay](../../tools/resolver-spike/src/validation_trials/sharing/prefetch.rs) feeds client packets into the workspace dispatcher and uses a real UDP forwarding peer. The trial clock holds steady. Fresh hits consume no waiter slot, and eligible refreshes use the existing bounded registry. The held worker must keep the original generation visible until release. The [decoder](../../tools/reference/compare_resolver_prefetch.py) compares both runs with the captured answers and rejects a control that changes the pending answer to the new address. Quiet windows are 50 ms.

This trial covers one forwarded A record. It leaves service configuration, traffic-driven periodic sampling, signed refreshes and multi-record chains unverified. Run from the repository root after the setup above.

```sh
bash tools/reference/capture_resolver_reply.sh --prefetch
bash tools/resolver-spike/run.sh --prefetch
```

## Current resolver replay

The historical candidate recordings include a second parent DNSKEY request on
the validated insecure-delegation path. The current UDP, DoT and DoH/2
expectations remove exactly that request. The checker derives the expected sequence from the historical
candidate inputs and retains every other request,
destination, flag and client outcome. The client replay continues to compare
all 39 replies with the pinned original. The signed-route replay also checks the ordered
request types for the validated insecure cut. This follows the earlier daemon replay at `a97327a`. Independent
compatibility review remains pending.

[Candidate expectations](../../tools/reference/resolver_spike_expected.py)

For local verification, use a locked validation build of the standalone
probe. Substitute the current mode in the following command and run it twice
for each of `forwarded-validation` and `validation`. The launcher under
`tools/resolver-spike` belongs to the source-bound historical replay.

```sh
set -eu
mode=forwarded-validation
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
out=$(mktemp -d)
binary=${CARGO_TARGET_DIR:-tools/resolver-spike/target}/debug/tdns-resolver-spike
outer=$(readlink /proc/self/ns/net)
python3 -B tools/reference/resolver_spike_expected.py "$mode" > "$out/expected.json"
for pass in a b; do
  mkdir "$out/$pass"
  timeout 25 unshare -Urn sh -ec 'ip link set lo up; exec "$@"' sh \
    "$binary" "$outer" "--$mode" "$out/$pass" > "$out/$pass.json"
  diff -u "$out/expected.json" "$out/$pass.json"
done
```
