# Pinned-original DoH connection comparison

The [current candidate qualification at `89252587`](current-89252587/README.md)
retains these original observations unchanged and refreshes the Rust runs.
The [earlier `dd714f96` checkpoint](current-dd714f96/README.md) remains retained.
The [earlier `9962a029` checkpoint](current-9962a029/README.md) remains retained.
The [earlier `95232e6b` checkpoint](current-95232e6b/README.md) remains retained.
The [earlier `d30a3e5b` checkpoint](current-d30a3e5b/README.md) remains retained.
The [earlier `7581a177` checkpoint](current-7581a177/README.md) remains retained.
The initial six-process comparison below binds `aaf22e8c`.

`S05-FORWARD-003` / MI-003 compares the pinned DnsServer and Advanced Forwarding
app with the standalone Rust daemon using one authenticated HTTP/2 peer and
the same traffic. Two fresh processes per mode run inside fresh user/network
namespaces with only loopback enabled. Each process resolves two distinct
names from each of two configured client groups, then repeats all four names.
DNSSEC validation, blocking, prefetch and stale serving are disabled.

| Mode | Successful TLS connections per run | POST mapping across the four cold names | Warm POSTs | Live TLS before shutdown | Live TLS after shutdown |
| --- | ---: | --- | ---: | ---: | ---: |
| Pinned original | 1 | 1, 1, 1, 1 | 0 | 1 | 0 |
| Rust default | 4 | 1, 2, 3, 4 | 0 | 0 | 0 |
| Rust reuse enabled | 2 | 1, 1, 2, 2 | 0 | 2 | 0 |

All 48 client replies match the declared A answer, owner, class, ID, question,
flags, EDNS fields and empty EDE/authority/additional sections. Cold TTLs must
be 59–60 and warm TTLs 55–60 within an independently bounded five-second
schedule. All observed TTLs were 60. Each process makes four complete POSTs;
its warm reads and the following 150 ms quiet window add none. The peer
records successful handshakes, negotiated protocol, session-resumption flags,
complete request bodies and connection ownership. It does not separately
count failed TCP/TLS attempts. These are sequential functional observations,
not load or latency measurements.

The original shares a connection across the configured groups. Rust's opt-in
reuse keeps the declared per-view isolation and therefore uses two. This
reduces connection establishment relative to Rust's default of four; it does
not establish an advantage over the original's one. `S05-DOH-REUSE` retains
this explicit count difference pending independent review.

[execution.json](execution.json) pins the source, complete runtime/fixture
objects, producer files, toolchain, dependencies, daemon and runner artifacts,
reference manifests and all six observations. Before and after each original
process, all eight available reference DLLs match the frozen manifests. The
runner separately checks four loaded assembly identities. The merged candidate `aaf22e8c` passed all
1,223 Rust workspace tests with 16 ignored, all-target Clippy and formatting.
Incoming work added an ECS profiling example, so the complete source snapshot
changed and all six captures were repeated. Production source and the actual
default-feature daemon artifact remained unchanged. No Rust runtime behavior
changed. The .NET runner build retained ten existing CA1416 warnings in unused
QUIC capture code; it had no errors.

To reproduce, build the existing `ResolverViews` development runner against
the frozen reference and app binaries, build the default `tdnsd` binary with
locked Rust 1.99.1, and use the optional environment declared in
[requirements-doh-reuse.txt](../../../tools/reference/requirements-doh-reuse.txt):

```sh
python3 -B tools/reference/capture_doh_reuse.py \
  --reference-root "$TDNS_REFERENCE_ROOT" --runner "$TDNS_DOH_RUNNER" \
  --daemon "$TDNS_DAEMON" --output "$TDNS_CAPTURE_OUT"
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison --archived
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-89252587
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

The output directory must be new. Keys, certificates, logs and raw captures
stay outside Git. Only reviewed synthetic normalized observations are
published. The comparator pins the original bytes separately, checks all
observations and rejects 24 mutation controls in four passing test methods.
Its `--archived` option checks retained observations without current-source
credit. No registered campaign baseline advances; all 29 registered campaign input sets now require requalification. The separate
[TLS 1.3/native pooled-route schedules](../DOH-CONNECTION-PROFILE.md#tls-13-resumption-and-native-pooled-route-recovery)
add candidate coverage. The [unpooled native reset and idle-close schedules](../DOH-CONNECTION-PROFILE.md#unpooled-native-reset-and-idle-close)
extend that coverage separately. The [TLS 1.2 schedules](../DOH-CONNECTION-PROFILE.md#tls-12-stateful-and-stateless-resumption)
add stateful IDs, stateless tickets and disabled controls. The [active upstream FIN extension](../DOH-CONNECTION-PROFILE.md#active-tcp-fin-during-an-incomplete-response)
covers bounded replay and prompt failure after incomplete DATA. Other active-close/write boundaries,
other socket-write failures, broader resumed-session permutations,
matched load, MC/DC, independent review and slice acceptance remain open.
