# Encrypted peer padding: response and cache observations

The [independent query and reply combinations](../encrypted-options/README.md#unsolicited-padding)
include the later unsolicited-padding correction and separate native controls.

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

The [release regression at `316f4a59`](rust-regression-316f4a59.json) used a
fresh target and reproduced the [ordinary cache daemon](../cache-default-68857437/README.md)
executable digest. The earlier collector built a debug daemon, which cannot
establish identity with that release build. Schema 3 binds the release
profile and the [EDNS fixture](../../../crates/tdnsd/tests/forwarding_config/edns.rs)
alongside the test entry point. The two isolated runs checked 16 client
replies, with no padding returned to clients and no warm peer traffic.
Reconstruction from the saved build and trial logs passed. The independent
query and reply combinations have their own results linked above.

The [regression at `48af38e9`](rust-regression-48af38e9.json) rebuilt the
ordinary daemon in an empty target directory. Its executable digest matched
the [default cache replay](../cache-default-48af38e9/README.md). Two isolated
runs verified 16 replies over DoT and HTTP/2. Neither run delivered padding
to the client or sent a warm query to the peer. The audit reconstructed
both runs from the retained binaries and logs.

The [replay at `bda7b2f8`](rust-regression-bda7b2f8.json) used the same
ordinary daemon as the [default cache checks](../cache-default-d91aae8d/README.md).
Both isolated runs passed. Across 16 replies, padding stayed on the
encrypted upstream hop and warm reads required no additional peer queries.
The collector reconstructed the report from the retained build and trial logs.

At `7e69d01d` the [ordinary Rust daemon regression](rust-regression-7e69d01d.json)
passed twice with the [default-feature cache](../cache-default-608c18b5/README.md)
daemon hash `8afbb5e4…`. The [earlier run](rust-regression.json) retains
its separate `1f9c3e96…` build identity. Each run checks eight DoT/HTTP/2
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

Run `python3 -B tools/reference/capture_padding_regression.py WORK`
with a new work directory. The collector builds the integration test and
ordinary daemon in order, then executes the exact test twice in separate
loopback namespaces. Add `--audit WORK/report.json` to reconstruct the
report from the retained binaries and logs without rebuilding.

The [offline checker](../../../tools/reference/verify_encrypted_padding.py)
and rejection tests verify the original and the Rust reports without .NET. The listed functional
gap is closed. Query-padding opt-in policy, structural coverage and independent
compatibility approval remain separate decisions and acceptance work.

## Current-source release regression

At `72b2ad10`, the release regression passed twice in distinct loopback
namespaces. Both runs verified eight replies across DoT and HTTP/2, keeping
peer padding off client replies and producing no warm peer traffic. The daemon
digest matches the current [default-feature cache build](../cache-default-72b2ad10/build.json).
The [source-bound report](rust-regression-72b2ad10.json) records the current
test, lockfile, build-message and isolated-run identities. The original
Technitium observations and their pinned runner are unchanged.
