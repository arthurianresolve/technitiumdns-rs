# Integrated forwarding at `4d5426ec`

Five independently retained build roles use the Rust 1.99.1 runtime at
`4d5426ec`: release stock, fixture-root stock, signed ECS observer, scoped
cache observer and the validation peer. Every repository path dependency
was freshly compiled for each role; compiler streams and executable hashes
are recorded in [build.json](build.json). All 134 release forwarding tests
passed, with daemon and driver hashes checked before and after the run.

Two release stock runs reproduce the independently frozen cache and retry
outcomes. Two co-hosted-authority runs match 94 controls in distinct daemon
processes. Six signed DoT/DoH ECS profiles cover IPv4/IPv6, overlap, exact
and zero-cap schedules across 64 more processes: 512 checked replies and
256 observer snapshots. The scoped-denial stock/observer pair adds 16 cache
publications and four more processes. The complete integrated denominator
is 162 distinct daemon processes.

The input inventory now includes the forwarding test modules, shared UDP
observer, helper script and all literal include fixtures. These files are
read from the producer Git tree independently of the submitted hash map;
missing, changed or dynamic include inputs cannot silently retain credit.
The original expectations and prior cohort are unchanged. Only reviewed
synthetic normalized wire witnesses and metadata are published; keys,
certificates, host paths and raw execution logs stay outside Git.

```sh
python3 -B tools/reference/verify_forwarder_trials.py
python3 -B tools/reference/verify_integrated_forwarder.py
```

This requalifies the existing scoped assertions. Signature, ECS, DO and
lifetime differences retain their pending dispositions. Other campaigns,
independent review, measured release MC/DC, load and slice acceptance remain
open. Timing and RSS samples in the release traffic reports are incidental
observations and support no comparative performance claim.
