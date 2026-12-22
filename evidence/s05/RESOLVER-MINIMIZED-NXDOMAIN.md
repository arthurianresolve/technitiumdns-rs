# S05 minimized NS negative replies

Case `S05-NEG-MINIMIZED-001` corrects an ordinary iterative resolver failure.
An A request for `absent.lab.example.com.` received NXDOMAIN while Hickory was
asking NS for that same owner. The adapter required identical question types
and converted the valid negative result into SERVFAIL.

The [implementation](../../crates/tdns-resolver/src/backend.rs) now accepts
same-owner, same-class NS NXDOMAIN for the original question. NS NODATA,
different owners and different classes retain their existing handling. Both
Hickory negative-result representations pass through the existing SOA,
referral and proof checks. Forwarded-result translation is unchanged.

## Reproduction and corrected runs

The [pre-correction observation](resolver-iterative-nxdomain-before-eca6ffa.json)
was reproduced from clean source `eca6ffa` using Rust 1.99.1, the committed
lockfile and `tdns-resolver/fixture-roots`. The daemon SHA-256 was
`a4cf379398666154989f70342a9d874b9461a300c92ffddc03f28c50c774d083`.
Validation off and on both returned SERVFAIL with no authority section after
the terminal NS lookup, with four and eleven peer queries respectively.

The [first corrected run](resolver-iterative-nxdomain-54ae4b1-a.json) and
[independent repeat](resolver-iterative-nxdomain-54ae4b1-b.json) each cover 36
scenarios and five client phases: cold, warm, CD, checked after CD and DO clear.
All 360 replies passed across both runs. The matrix includes valid and altered
positive signatures, NODATA, NXDOMAIN and invalid denials for algorithms 15,
18 and 19, with validation off and on. Warm reads made no additional peer
requests. Large signed replies completed over TCP after UDP truncation.

Both runs used source `54ae4b1` and daemon
`bd3dac6ee49b7f4d4c1fb6640ce48e94d362573d324c7286a103c64391df8557`.
Their runtime objects also match `295f8ad` and merge `9cb17b4`, which includes
the contemporaneous `dev` update at `b1ce497` without changing the runtime.

The [replay](../../tools/reference/replay_iterative_nxdomain.py) uses the
synthetic authority peer and explicit expected outcomes. It requires the
negative result to arise from a terminal NS lookup without an A lookup.
The [offline checker](../../tools/reference/check_iterative_nxdomain.py)
checks source, tools, executable and process identities, the full outcome
matrix and nine rejection controls. The original expectation remains the
[frozen Technitium negative reference](resolver-negative-proof-reference.json):
its valid NXDOMAIN retains signed SOA/NSEC proofs and its checked invalid
denial returns SERVFAIL. This correction restores that behavior; it introduces
no intentional compatibility exception.

## Refreshed evidence

After the runtime correction, the following suites were actually rerun.
Earlier records remain pinned historical evidence; current-source checks
continue to require the corrected runtime.

| Scope | Recorded result |
|---|---|
| Positive and negative admission | [Eight stock/observer daemons, 48 replies and 24 cache snapshots](resolver-admission-cache-54ae4b1.json); ten rejection controls. |
| Native ECS source cap zero | [Two independent runs](resolver-ecs-cap-zero-native-54ae4b1-pair.json); unchanged client replies and cold/warm peer work. |
| Unsolicited iterative ECS | [Two independent runs](resolver-iterative-unsolicited-ecs-native-295f8ad-pair.json); ordinary signed control accepted and unsolicited scope rejected in both validation modes. |
| Stale referral | [Publication and subsequent reads](resolver-stale-referral-cache-295f8ad.json), plus [both recovery deadline orders](resolver-stale-referral-recovery-295f8ad.json). |
| Signed encrypted ECS | Six DoT/DoH overlap, exact-source and source-zero profiles at `295f8ad`: 512 replies and 256 selected-entry snapshots across stock and observer daemons. |
| MTL forks | [Twelve trials](pq-dnssec-mtl-forks-295f8ad.json), including downstream Unbound validation. |
| Algorithm-19 rollover | [Two ZSK schedules](pq-dnssec-mtl-rollover-295f8ad.json) and [144 KSK/parent-DS transition replies](pq-dnssec-mtl-ksk-295f8ad.json). |
| PowerDNS Authoritative | [Eighteen online/presigned algorithm-18 trials](pq-dnssec-powerdns-authority-295f8ad.json). |
| PowerDNS Recursor | [Ten paired algorithm-18 scenarios](pq-dnssec-powerdns-recursor-295f8ad.json), covering 140 typed replies. |
| BIND | [64 encrypted IPv6 trials](pq-dnssec-bind-ipv6-295f8ad.json) and [seven iterative scenarios twice](pq-dnssec-bind-live-parent-ds-295f8ad.json). |
| Cross-zone aliases | [First run](pq-dnssec-cross-zone-295f8ad-a.json) and [repeat](pq-dnssec-cross-zone-295f8ad-b.json); 120 typed replies. |
| Integrated algorithms and policy | [42-workload algorithm suite](pq-dnssec-algorithms-9cb17b4.json) and [55-scenario policy suite](pq-dnssec-policy-9cb17b4.json), each repeated in a fresh isolated process with unchanged typed summaries. |

All peers were synthetic, in private network namespaces. The installed DNS
service was not started. The PowerDNS cross-zone runner needed a short
temporary path for its Unix control socket; the initial long-path attempt
failed before DNS observation and was replaced by the two completed runs.

## Verification and remaining gates

The source correction passed the locked resolver suite. The focused Rust
regressions reject NS NODATA, different owners and different classes, and cover
both negative-result representations. The evidence checker also tests altered
results, phase order, DO/CD state, reused processes and the failing baseline.
The full repository evidence verifier includes the new regression and all
refreshed source bindings.

Q027, Q043 and Q044 remain open for their outstanding integrated evidence and
independent reviews. The added negative-result decisions remain unmeasured
for MC/DC. This functional correction establishes neither complete S05/S06
acceptance nor a new performance or general superiority claim.
