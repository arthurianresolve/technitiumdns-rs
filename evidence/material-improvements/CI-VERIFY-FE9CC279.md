# Runtime verification at `fe9cc279`

The [hosted runtime job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52453155604/job/162263878427)
tested `fe9cc279f83ccf99614829983c29434b2e86c685` on Rust 1.99.1. Locked
offline workspace build and all-target Clippy passed. The complete default
workspace test step passed 1,202 tests with zero failures and 16 ignored
tests across 98 reported test groups, including doctests. Administration
deadlines, configuration-header replay and feed-status restart also passed.
This establishes the default workspace result; the complete workflow failed
at the subsequent standalone transport-harness dependency check.

## Destination-counter lock reconciliation

`cargo +1.99.1 fetch --manifest-path tools/transport/destination-counter/Cargo.toml --locked`
rejected the harness lockfile before compilation. A local locked offline
metadata query reproduced that rejection. The lockfile omitted the current
`tdns-transport -> tdns-config -> serde_json` dependency path.

`cargo +1.99.1 update --manifest-path tools/transport/destination-counter/Cargo.toml --workspace --offline`
reconciled the lock at `7e0b97304bf16f268c407a04969442fb5eca74d9`. No existing
package version changed or package was removed. It added `tdns-config`
0.1.0, `serde_json` 1.0.157 and `zmij` 1.0.23, and recorded Serde's existing
derive dependency. Every added package record exactly matches the root
workspace lockfile. No manifest or production Rust source changed.

Locked offline metadata and the harness build then passed on Rust 1.99.1.
The local build used two jobs, dev debug information zero and incremental
compilation disabled in a private target overlay. Two fresh network
namespaces each exposed only loopback, with the synthetic scoped IPv6
address `fe80::53%1`. The unchanged handler-counter observer and checker
passed all five destination counts in each run, including out-of-order
reply completion. The [normalized source-bound report](destination-counter-7e0b9730.json)
retains the compiler, binary digest and exact manifest, lock, observer and
checker digests. Raw TSV observations remain outside Git.

Five other standalone tool lockfiles passed offline metadata checks.
`tools/decode-alloc` could not resolve the uncached `allocation-counter`
package offline; this is a local dependency-availability gap, not evidence
that its lockfile is stale. No other lockfile was changed.

## Remaining checks

Repeat the hosted runtime workflow beyond the destination-counter step,
including wildcard UDP, decoder, service, authority, packaging and optional
DNSCrypt checks. The integrated evidence job separately requires current
forwarder and other affected campaign captures. The [fresh Q046 pair](candidate-resource-comparison.json)
and [DNSCrypt release refresh](../dnscrypt/SOURCE-REFRESH-4C12875B.md) retain
their narrower scope. Independent review, measured decision coverage and
slice acceptance remain open.

## Runtime follow-up at `69e7d26a`

The [next hosted runtime job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52454479574/job/162268225938)
passed the complete default workspace suite again. It also passed the corrected
destination-counter build and replays, wildcard UDP, decoder, service, IPv6 ECS,
authority, zone publication, forwarding/admission, package smoke, source-removal
and reuse checks, optional DNSCrypt compilation, all 11 DNSCrypt protocol unit
tests, and the administration replay. The final independent interoperability
step failed after the initial UDP/TCP peer exchanges.

Its fixture assumed that the next stderr line after SIGUSR2 must be the reload
result. The daemon's main task also prints an admission snapshot for that signal,
so the independent signal handlers can emit either record first. The corrected
[reader](../../tools/transport/dnscrypt/interop.py) accepts only the four known
admission-record prefixes before the required DNSCrypt status, with a bound
covering both signals' snapshots. It still rejects a wrong reload result, an
unknown diagnostic, EOF and excessive telemetry. All five
[reader controls](../../tools/transport/dnscrypt/test_interop.py) passed locally.
The [dedicated interoperability job at `c05032b7`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52457213565/job/162277215724)
passed both suites over IPv4 and IPv6 twice, covering eight independent
fixture profiles and their UDP/TCP peer exchanges. Its five reader controls
also passed on the hosted runner. No daemon behavior changed. The wider
runtime job's egress and signed DNSCrypt stages have their own remaining
verification obligation.

The [ordinary DNSCrypt decision workflow](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52454479673)
passed source freshness, both release-profile reports and the retained paired
samples. This does not resolve the integrated forwarder's stale runtime or
the remaining campaign, coverage and independent-review obligations.
