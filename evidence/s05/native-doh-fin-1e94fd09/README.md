# Native FIN response-phase repair with a reused original baseline

The candidate is `1e94fd097d0bac4236dbdc8c83ff48eab01712ee`. Eight fresh
Rust processes reused four frozen original observations produced at
`4320912140415d6e3301211c1f724cf86d815970`. This cohort contains **no new
original executions**. Its original observations and reference manifest are
byte-identical to that earlier publication. The [execution record](execution.json)
binds the earlier execution record and all 46 identical capture inputs at both
producers; it does not relabel the originals as candidate executions.

All 84 represented client replies and diagnostics agree. Every mode now sends
four POSTs and one FIN. The original DO bit remains false and Rust's remains
true. All authorities retain `peer.lab.example.com:8854`.

The controller's private copy-stage manifest incorrectly named the candidate as
the original producer. That file is excluded. The committed reference manifest
is the unchanged original manifest. The source-bound offline comparison passes;
a subsequent merge changed a shared capture helper, so the
[fresh merged-input cohort](../native-doh-fin-7547fce7/README.md) supplies the
current check. Historical findings and independent review remain visible.
