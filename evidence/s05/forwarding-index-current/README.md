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
- Run 15 imported daemon configurations and two physical client views against
  distinct loopback peer answers. Compare replies, actual peer sockets, private
  cache partitions, warm work and selected-route observer fields. Each execution
  has 721 client exchanges, including the default-forwarder control.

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
