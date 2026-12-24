# Forwarding-index comparison in progress

`S05-FORWARD-001`, Q033. This folder currently freezes synthetic inputs and the
development recipe. It contains no qualified execution report or approval.
The [historical selector diagnostic](../FORWARDING-INDEX.md) and its open
integrated comparison retain their existing scope.

The planned comparison has two layers:

- Replay the original forwarding, single-label, route-decision and multi-pattern
  fixtures through the imported Rust policy with the index and the exact prior
  linear scanner. Compare selected rule, target transport, endpoint, validation
  flag, view and local-authority callback against fresh original observations.
- Run 16 imported daemon configurations and two physical client views against
  distinct loopback peer answers. Compare replies, actual peer sockets, private
  cache partitions, warm work and selected-route observer fields. Each execution
  has 769 client exchanges, including the default-forwarder control.

[Inputs](inputs.json) ·
[Case and overlays](../../../tools/reference/forwarding_index_case.py) ·
[Build and capture](../../../tools/reference/capture_forwarding_index.py) ·
[Comparator](../../../tools/reference/compare_forwarding_index.py) ·
[Harness controls](../../../tools/reference/test_forwarding_index_case.py)

The daemon layer uses UDP and nonvalidating targets. The descriptor layer
retains the original mixed transport/validation fields; it does not execute
TLS or DNSSEC validation. The old scanner is substituted into a private copy
of the current daemon. Its selection and matching functions must be byte-identical
to the pre-index revision. It is an algorithm control on the current runtime,
not a claim about every behavior of the historical daemon.

Builds clean repository path packages while preserving external dependency
caches. An unmodified index daemon must match the qualified stock executable.
Original common-input controls and two fresh original captures precede Rust
comparison. Retain all attempts and raw artifacts privately. Review and qualify
the observations before replacing any gate or freshness claim. The global
integrated-evidence guard, other route/lifecycle cases, performance, structural
coverage and independent acceptance remain open.

The first attempt at `d7aecd54` completed both parent daemon controls and all
96 existing selector observations twice, matching the frozen reference. Its
expanded daemon runs both stopped at client ID 44301. A focused reproduction
identified a separate service-internal callback: ID 0 and client `0.0.0.0:0`
over the internal TCP API. It was not the physical client's event. Pinned
`ResolverDnsCache.QueryAsync` performs internal authoritative cache probes;
`DnsApplicationQueryClosestDelegationAsync` separately walks NS suffixes. The corrected observer retains these
callbacks separately and validates their protocol, question, recursion state
and absent response. Physical-client correlation remains mandatory. Headers,
questions and client endpoints are also snapshotted at observation time. All
failed and diagnostic artifacts remain private and unchanged.

The paired original selector observations also show that an uppercase configured
rule falls through to the catch-all for the lowercase question. The fixture
retains this observed legacy behavior and adds a lowercase positive control.
These observations are reference evidence, not Rust-derived expected values.

At producer `b34d9a0c`, the corrected capture completed both original parent
controls, all ten selector processes and both 769-exchange daemon matrices.
The original common-input and selector checks pass. The first physical-row
normalization attempt rejects root query `44025` as `input drift`: both retained
requests match the case encoder and contain a single root label, while the
shared response checker's root encoding differs. This comparator blocker must
be resolved before original qualification and Rust replay. No index, prior-scan
or observer candidate executions have started. Raw auditing, report generation
and rejection controls remain outstanding; this folder still contains no
qualified execution report. All earlier attempts remain retained privately.
