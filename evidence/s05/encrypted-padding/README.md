# Encrypted peer padding: response and cache observations

Eight fresh pinned Technitium processes checked padded and unpadded peer
replies over DoT and HTTP/2, twice per case. All 16 cold/warm client replies
returned A `192.0.2.45` at TTL 60 without padding. Each process made one cold
peer request and no warm request. Direct cache inspection found the A at
TTL 60 after both reads. [Original observations](original.json)

The positive peer control supplies a 31-octet zero-filled EDNS option 12,
matching the existing Rust daemon regression fixture. Padded peer replies
were 107 bytes; unpadded controls were 61 bytes. Original queries were 56
bytes without padding; client replies were 72 bytes with empty OPT records.
AD/CD remained clear. DoT authenticated one connection per fresh case with
SNI `localhost`; HTTP/2 request metadata was checked. This does not qualify
connection reuse under load.

The [development collector](../../../tools/reference/capture_encrypted_padding.py)
builds the project-owned runner against pinned server/library/app assemblies.
The runner verifies loaded assembly hashes. Reports bind sources, inputs,
runner binary and raw-report digests. Normalization checks DNS correlation,
question, A data, flags, padding, TTL, selected route and cache records. Raw
packets, TLS credentials and logs remain outside Git. Existing fixtures leave
the new capture options disabled.

The [ordinary Rust daemon regression](rust-regression.json) passed twice
with the exact stock daemon hash `1f9c3e96…`. Each run checks eight DoT/HTTP/2
client replies, query padding off/on, 56/128-byte peer queries, no delivered
reply padding and zero warm peer requests. The enabled case supplies the
same 31-octet peer padding. These executions total 16 verified Rust replies.
They do not measure switch-off behavior with an unsolicited padded peer reply.

The initial Rust invocation used Cargo's test dependency graph, producing a
different daemon hash. A shared target also retained an observer artifact.
Neither supplies the accepted ordinary-build result. Fresh targets reproduced
the test graph separately. After compiling the harness, a separate ordinary
daemon build reproduced the stock hash. Invoking the compiled harness directly
then passed twice, with the daemon hash checked before and after each run.
The separately isolated admission rebuild reproduced its earlier hash too.
Always keep stock and observer worktrees in separate Cargo targets.

To reproduce, compile the `forwarding_config` test with Rust 1.99.1,
`--locked --offline --no-run --message-format=json` in a fresh target and
retain the reported test executable. Then build ordinary `tdnsd` in that
target. In fresh loopback-only namespaces, invoke the retained executable
with `--exact s05_forward_004_padding_stays_on_the_encrypted_upstream_hop
--nocapture`. Both builds used `CARGO_PROFILE_DEV_DEBUG=0` and
`CARGO_INCREMENTAL=0`.

The [offline checker](../../../tools/reference/verify_encrypted_padding.py)
and rejection tests verify both reports without .NET. The listed functional
gap is closed. Query-padding opt-in policy, structural coverage and independent
compatibility approval remain separate decisions and acceptance work.
