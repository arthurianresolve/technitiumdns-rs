# S05 DoT forwarding connection baseline

Status: diagnostic baseline for the project-owned `--forwarding-config` DoT
route. It does not establish S15 production performance acceptance or a
Technitium reference comparison. The follow-up below tests sequential reuse.

The immutable harness is [`tools/perf/profile_forwarding_tls.py`](https://github.com/arthurianresolve/technitiumdns-rs/blob/834c683f6c40c1ef82a2791e31e64ac661dadf67/tools/perf/profile_forwarding_tls.py)
at `834c683f6c40c1ef82a2791e31e64ac661dadf67` (SHA-256
`2bf7b650f9e4323f45789fe30ace79294c3c33cd180e9fcc4b27fd2e87e716d8`).
It starts a fresh daemon and controlled loopback DoT peer for each run, uses a
temporary self-signed server certificate, sends one warm-up query, 64 distinct
cold A questions, then the same 64 questions as warm repeats. It verifies DNS
ID, question, RCODE, answer address and TTL, client response source, peer
request count, and TLS handshake count. Temporary key material is deleted.

## Reproduce

From the repository root with Rust 1.99.1, the committed lockfile, Python 3
and OpenSSL on PATH:

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd
mkdir -p .reference/perf
python3 -B tools/perf/profile_forwarding_tls.py --runs 3 --questions 64 > .reference/perf/dot-834c683.jsonl
sha256sum .reference/perf/dot-834c683.jsonl
```

The raw latency arrays remain under ignored `.reference/`; they are not
committed. The observed raw JSONL SHA-256 was
`165c57ed9c0c524f7010e8ac133675401fb426b1b0257a9b872ba94dde16e952`.
The run reported `dirty: false`, Rust 1.99.1, Linux x86_64, Python 3.13.5,
OpenSSL 3.5.10, `Cargo.lock` SHA-256
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`,
and release `tdnsd` SHA-256
`c7e5427073540fcfd40608d590cfd0ffc86614f35762d206216c47628b335663`.

| Run | Cold p50 (µs) | Cold p95 (µs) | Warm p50 (µs) | Warm p95 (µs) | TLS handshakes after cold / warm | Upstream queries |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 43,946.5 | 44,163 | 69 | 169 | 65 / 65 | 65 |
| 2 | 43,947.5 | 47,799 | 82 | 101 | 65 / 65 | 65 |
| 3 | 43,945.5 | 44,154 | 69 | 180 | 65 / 65 | 65 |

Every cold question opened a new TLS connection; the warm phase used cached
answers and sent zero additional upstream queries in each run. These are
observations of this configuration and workload. The host was shared and no
CPU isolation, reference daemon, throughput saturation, confidence interval,
CPU or RSS measurement was performed. A connection-reuse candidate should be
compared on the same controlled peer with cold *cache misses* after warm TLS
establishment, plus idle expiry, certificate rotation, source-address changes,
failure recovery, cancellation and view isolation. The S15 dedicated-host
benchmark gate remains separate.

## Bounded sequential reuse

S03-EGRESS-001 and S05-FORWARD-002 apply to the selected forwarding route.
The separate native resolver uses its own transport. The pool keeps one idle
stream per key and at most 16 across a forwarder. The key contains the full
namespace, endpoint, source preferences, TLS name and trust digest. Checkout
rejects streams idle for 10 seconds or aged 60 seconds. A periodic sweep
reclaims unused streams. Active exchanges retain the resolver deadline and
admission limits. A cancelled exchange drops its lease. There is no automatic
resend after an ambiguous write.

The [paired CI diagnostic](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50451860718/job/155671594544)
built both debug binaries from the same checkout with the same compiler.
The candidate used the patch integrated at 956bb11. Each trial sent one
warm-up, 64 distinct misses and 64 warm repeats. All six trials used 65
upstream questions. Warm hits added no upstream traffic or connections.

| Trial | Earlier handshakes | Pooled handshakes | Earlier cold p95 (µs) | Pooled cold p95 (µs) |
|---|---:|---:|---:|---:|
| 1 | 65 | 1 | 42,986 | 382 |
| 2 | 65 | 1 | 43,030 | 420 |
| 3 | 65 | 1 | 42,985 | 397 |

The [integrated lifecycle test](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50452391971/job/155673258056)
used two views of the same upstream. It observed one separate stream for each
view, reuse on subsequent misses, a new handshake after idle expiry and no
peer query for a warm read. The [test](../../tools/perf/check_dot_reuse.py)
runs inside an isolated loopback namespace.

These debug timings are sensitive to socket scheduling and the Python peer.
Keep S05-DOT-REUSE open for a pinned original comparison, certificate
rotation, mid-exchange disconnects and independent review. S15 requires
dedicated-host measurements.
