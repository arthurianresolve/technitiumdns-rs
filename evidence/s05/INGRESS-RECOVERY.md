# S05-ADMISSION-001 ingress task and accept recovery

17 December 2026 review of the submitted five-file recommendation. The
relevant production code is in [`tdns-transport::ingress`](../../crates/tdns-transport/src/ingress.rs).
Before this change, `Tasks::finish` propagated a task `JoinError` out of the
UDP, TCP and QUIC listener loops. A panicking handler could therefore stop a
whole listener, and the task's peer slot could not be returned because its IP
was only the successful task result. `serve_connections` also returned on
Unix `EMFILE`, `ENFILE` and `ENOBUFS` from `accept`.

The listener now records each spawned task ID and admission peer before it
runs. Completion, panic and cancellation all remove that ID and return its
peer slot. The new listener log records panic or cancellation by category and
task ID without adding the handler's panic payload; the runtime panic hook
can still print that payload separately. Transient accept errors use the existing
100 ms backoff. Consecutive backoffs are counted in rate-limited log lines;
there is no transport metrics exporter yet. Fatal accept errors still stop the
listener. Only `libc` was added as a direct dependency, using its version
already locked by the workspace.

The [regression tests](../../crates/tdns-transport/tests/ingress_recovery.rs)
make a UDP and a TCP handler panic with one global and one per-peer slot.
Each listener then answers the next request from that same peer. Unit checks
cover cancelled-task slot return and the three resource error classes. This
is a Rust robustness correction. No pinned C# task-panic or file-descriptor
exhaustion observation exists, so it makes no original-server compatibility
claim. S05/S06 integrated acceptance remains open and this source change
has an [integration rerun at `188c501`](INTEGRATION-2026-12-17-188C501.md).

The tests were run against an ignored `git archive` of pre-change `1a1d8ca`
with the same new test file: **zero passed, two failed** (exit 101). After
the synthetic panic, the TCP follow-up got `ConnectionRefused` and the UDP
follow-up timed out. The raw failure log is retained at ignored
`.reference/ingress-before/failed.log`. On the corrected source, both tests,
the two focused unit checks, all `tdns-transport` tests and crate Clippy
passed on Rust 1.99.1. The error-class unit check proves classification;
injecting a real `accept()` resource failure remains a separate operational
observation.

The first pushed code candidate `a894cab` had an incomplete development-tool
lockfile: [Resolver trial CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50043772275)
failed at `cargo +1.99.1 fetch --locked` before any resolver test. The separate
`tools/resolver-spike/Cargo.lock` now records the already locked `libc` edge.
An offline build without `--locked` updated that one edge; the subsequent
locked offline build passed. Commit `188c501` carries the correction. The
failed CI remains linked; rerun CI on the corrected commit before claiming
that workflow passes.

| Other recommendation | Assessment |
| --- | --- |
| Shard the native state and replace FIFO/order scans with LRU | The mutex and linear `retain` are real. No measured contention or hit-rate evidence supports a cache policy change yet. Keep the bounded existing behavior until Q042/S15 performance workloads justify a design and compare eviction effects. |
| Increase Hickory iterative cache sizes | The 64-entry name-server/validation settings are real. Changing them can alter peer-work counts already open under Q040; require controlled working-set and latency evidence first. |
| Share normal, unchecked and fallback resolver connection state | They are deliberately separate policy clients. Pool sharing needs a cache/trust isolation proof and a measured connection-reuse baseline. |
| Remember EDNS-broken peers | Per-query plain fallback matches the pinned timeout recovery schedule. A cross-query shortcut changes peer traffic and needs independent capture. |
| Map more upstream errors to public RCODE/EDE | The current collapsed failure path is real. Client diagnostics require a pinned error matrix before changing them. |
| Reply to overload rather than silently drop | `Failure::Busy` is explicitly a silent admission result in native service. A reply is a policy change requiring the pinned overload comparison. |
| Configure stale retry and repair an empty failure queue | At this review's candidate, `failure_secs` was configurable but the stale retry was fixed at 10 seconds. The [subsequent hot-path change](RESOLVER-HOTPATH-REVIEW.md) uses the configured interval and reopens Q027 for nondefault original capture. The failure order and map are mutated under one mutex, so an empty order with a full map is not reachable through normal admission. |
| Add UDP reuseport, RRL, cookies and concurrent TCP processing | These are Q042/S15 transport and amplification workloads. [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html#section-6.2.1.1) recommends concurrent TCP handling, but the current sequential path handles pipelined frames and does not violate response correlation. Measure before changing wire order or resource bounds. |
| Require only HTTP/2 ALPN for DoH | The project intentionally supports bounded HTTP/1.1 and peers without ALPN; the [paired DoH evidence](RESOLVER-DOH.md) and tests cover both. Requiring only h2 would remove tested behavior. |
| Change DoT SNI, canonicalize TLS trust digest, add Happy Eyeballs/keepalive | `TlsConnector::connect` uses the supplied name in the direct transport path. The later [native DoT SNI correction](DOT-SNI.md) passed a named-host-only fixture twice, and a follow-up original-server capture measured the configured name in two DoT ClientHellos. The raw PEM digest conservatively partitions trust policies. The upstream endpoint is already a concrete IP, so Happy Eyeballs does not apply to this connector. Recheck connection reuse under its own workload. |
| Cap or merge ECS scans and unify caches | `ScopedCache` already has a global entry and byte bound; `select_scope_by` makes at most two scans of one bounded tuple. The native and explicit-peer caches are separate production paths with different state contracts. The [Q043 review](ECS-CACHE-REVIEW.md) remains open, but replacing either cache without paired state and performance evidence would not close it. |
