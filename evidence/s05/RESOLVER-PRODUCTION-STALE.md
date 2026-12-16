# S05 opt-in unsigned stale forwarding candidate

The production resolver now supports `--serve-stale-seconds 10..604800` with
an explicit UDP default peer or a native forwarding route. It retains admitted
unsigned A, NXDOMAIN and NODATA entries after their fresh TTL for the selected
window in the same bounded, view-partitioned cache. The daemon uses a 600 ms
client stale wait, an advertised stale TTL of 30 seconds, and a 10-second
failed-refresh retry delay. Its four-second worker deadline is independent of
the first client's deadline. With no flag, the old expiry behavior applies.
The library policy is configurable for isolated tests and rejects zero or
unbounded timers. The maximum retention is seven days.

A fresh eligible entry wins over any stale ECS scope. After fresh expiry, one
bounded worker attempts a refresh. A valid reply before the short wait goes
to the client and replaces the old generation. If the short wait elapses, the
client gets stale data while the worker continues. A failed refresh sets a
separate retry deadline; reads in that interval return stale immediately
without another peer request. A successful changed answer that this narrow
cache cannot store, such as a CNAME, removes contradicted A/negative scopes.
An answer with no upstream ECS provenance clears the question's cache key. An
ECS-scoped answer clears every overlapping scope, including a broader stale
fallback, while retaining disjoint scopes. The original stale capture did
not include this response shape; [S05-STALE-SCOPE](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
records the pending comparison and review.

Under declared capacity pressure, a new admissible answer reclaims stale
entries first; an oversized answer does not displace them. An incomplete
NOERROR referral is treated as a failed refresh and leaves
the stale generation available. The [compatibility register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
records that conservative referral behavior for independent review.

The stale reply retains the old A or SOA and reports TTL 30, or the smaller
remaining retry interval after a failed refresh. An EDNS client receives EDE 3
(`Stale Answer`) for A and NODATA, or EDE 19 (`Stale NXDOMAIN Answer`) for
NXDOMAIN, with the original's `name A IN` text form. A plain client gets no
OPT. Public ECS is rebuilt from the current client and validated upstream
scope; the first client's option is not replayed. Signed and DNSSEC-bearing
replies are not admitted to this unsigned cache.

The controlled resolver tests cover the eight unsigned scenarios in the
[pinned reference](RESOLVER-STALE.md): held A refresh, early A refresh, early
SERVFAIL, no old entry, past stale limit, held NXDOMAIN, held NODATA and
early NXDOMAIN replacement. Additional controls cover a caller deadline
shorter than the configured stale wait, fresh-broad ECS precedence over a
stale-narrow entry, failed-refresh backoff, CNAME replacement, overlapping
ECS invalidation with a disjoint stale survivor, and an incomplete referral.
The daemon process test sends a real UDP client query,
holds the peer's refresh beyond the 600 ms wait, checks TTL 30 and EDE 3,
then verifies the late new A and zero extra warm peer packets. Startup tests
reject missing resolver and out-of-range stale windows before readiness.

These are synthetic Rust candidate checks. They use a shorter 300 ms library
wait and real monotonic time; they are not a matched original-versus-Rust
schedule comparison. The signed stale capture, signature-expiry policy,
DNSSEC validator, failure-cache parity, precise generation metadata,
prefetch, matched eviction policy, nonempty upstream EDE handling and measured
resident memory remain open. Q027 and S05 are not accepted from these tests.

Local verification on `dev` before commit: the locked, offline workspace test
suite, workspace build, strict all-targets Clippy and formatting check passed.
The evidence verifier passed 65 tests and confirmed the existing 24 exact TTL
matches and four rejected comparator controls. The API plan checker reported
287 consistent pairs; its optional client and upstream source comparisons
were not run. `git diff --check` passed. These checks do not constitute an
independent S05 acceptance review.

```sh
cargo +1.99.1 test --locked --offline -p tdns-cache
cargo +1.99.1 test --locked --offline -p tdns-resolver --test stale_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --test process
python3 -B tools/reference/verify_evidence.py
```

The timer and stale-response approach follows
[RFC 8767 sections 4–6](https://www.rfc-editor.org/rfc/rfc8767.html#section-5).
