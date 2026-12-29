# Native admission and cache state at `27f3905a`

This cohort predates the [deadline-default change](DEADLINE-DEFAULTS-F78DAC80.md).
Its checks support the source recorded below. They do not qualify the newer
defaults; the affected campaign baselines remain unchanged pending recapture.

The [hosted capture and retained-build audits](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52458628093/job/162281849933)
passed on `27f3905a9a95d139b65d1fae3208ad858bd9e10e`. The
[workflow](../../.github/workflows/native-cache-capture.yml) used the existing
stock, admission-observer and cache-observer recipes, unchanged fixture
expectations and isolated loopback namespaces. It froze one stock parent
and compiled two distinct observers. All repository path dependencies were
rebuilt and checked by the existing artifact auditors.

| Record | Observations and checks |
|---|---|
| [Admission](../s05/admission-cache-27f3905a/report.json) | Eight stock/observer trials, both positive and negative suites, two repeats per variant. All ten admission controls rejected their mutations. S05-STALE-001 and S05-POS-EDE-ADMISSION retain their existing scope. |
| [Cache state](../s05/cache-state-27f3905a/report.json) | Thirteen schedules in 52 stock/observer trials, 72 daemon identities and 108 observer snapshots. All five snapshot controls rejected missing or inconsistent observations. |

Both reports are nonvalidating UDP-client observations, including the cache
suite's UDP-to-TCP fallback. The stock daemon emitted no private observer
markers; that absence is not a measurement of an empty cache. The observers
supplied the positive snapshot controls. Representative load, performance,
accepted MC/DC pairs, integrated acceptance and independent review remain
explicitly outside this qualification.

The shared stock SHA-256 is
`0378fa43fca2365ea5af9a4a33034adc6ac95a5eec510d5dc9771eb16acabe99`.
Admission and cache-state observer hashes are respectively
`00de8d59215800a90d555f755c59eba606935710929d2c68793fa3b6330c4b35`
and `d756bcbe3ef35ca67e9b313e98d3b50c9ee5b1868da16d08425c96a2a3bef924`.
The complete stock build records are identical across the two reports. Both
use Rust 1.99.1, the fixture-root feature, locked offline builds, no incremental
compilation and zero dev debug information. The daemon remains independent
of the C# reference; original expectations stay in the frozen fixtures.

The normalized reports were copied unchanged from artifact `18118931299`,
whose archive digest is
`88f2cbb92917e50c87b874194e5841b57a53c70c0247a057177843577bbec251`.
Their individual SHA-256 digests are
`5422d740ce576837991b82e15b5bf43468b7275befe3071772c6a0fdc8e6d22c`
for admission and
`a1e84a05725781a901265999760819ffa10cff0474774f5e39fc2e5be20ec0a9`
for cache state. Raw captures, build logs and binaries remain outside Git.

The [admission verifier](../../tools/reference/verify_admission_cache_refresh.py)
and [cache verifier](../../tools/reference/verify_cache_state_refresh.py)
validated the fresh reports locally and retained the `c1ee97d7` reports as
explicit archive checks alongside the earlier history. Neither frozen
expectations nor comparison rules changed. A passing scoped comparison does
not resolve outstanding original-server differences or accept S05/S06.
