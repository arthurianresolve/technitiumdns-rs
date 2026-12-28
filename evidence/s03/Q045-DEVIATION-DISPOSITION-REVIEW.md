# Q045 compatibility deviation disposition review

**Review date:** 2026-12-28

**Independent reviewer:** GPT-6.1-Sol Codex subagent, read-only audit

**Candidate reviewed:** `a89877fd2f3c2380a3aa6d6f165492683c6d77cf`

**Disposition:** approve `S03-UDP-LINK-LOCAL` as a scoped compatibility improvement.

This review covers only whether wildcard UDP replies should preserve the
queried IPv6 destination address, listener port and ingress interface scope.
It does not accept Q045, close the S03 slice, or claim release-wide structural
coverage.

## Evidence and source review

- The historical `4d2ce223`, current-original `b044931f`, and Rust refresh
  `0ffdc971` paired reports reconcile against their retained raw archives with
  `tools/transport/check_paired_interface_udp.py`. The reports retain exact
  DNS reply pairs, source endpoints, scope, bind failures, process identities
  and input digests. The Rust refresh reused the `b044931f` C# observations;
  it did not recapture the original actor.
- Across the paired cohorts, all 16 cross-actor DNS response pairs match and
  Rust preserves all 16 queried endpoints, including each scoped IPv6 reply.
  The original uses ephemeral IPv6 ports and varies its source address. The
  reason for that address variation remains unknown.
- The pinned original source is `9c16176002f17d88a255180d2668169411dc39e7`,
  file blob `315c9da00051e43b7412759d1e694423b971dc9e` at
  `DnsServerCore/Dns/DnsServer.cs`. It builds `sourceEP` from packet-info
  address and listener port without an interface scope, tries to bind a new
  socket, and later processes the response on the non-null socket after a
  bind exception. This is consistent with the observed ephemeral-port path;
  it does not explain the exact kernel-selected address on each reply.
- At the reviewed candidate, `udp_destination.rs` and `ingress.rs` have the
  same Git blobs as the tested Rust source at `0ffdc971`:
  `56bb9e1866fa512a753bbf2bb5b08d5dfd371302` and
  `9f0f8385e875c5b3c85fe8480e5dbf6f68eee9f4`, respectively. The adapter
  carries the received IPv6 interface scope into the reply source selection.

The endpoint-preservation choice is supported without claiming a cause for
the original address variation. The paired evidence is limited to the tested
Linux wildcard-listener topology. Paired process counters remain aggregate,
the original IPv6 controller count is unscoped, explicit positive listener
group controls are Rust-only, and upstream request bytes differ because the
original adds an EDNS OPT record.

## Remaining Q045 work

Keep Q045 and S03 open for the separately required critical-condition mapping,
measured release-path coverage and slice acceptance review. Reopen this
deviation if the UDP destination adapter, listener selector, capture harness,
pinned C# probe, reference build, kernel/topology or transport-counter schema
changes.
