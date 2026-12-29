# HTTPS origin authority — S05-FORWARD-003 / Q033

Hickory's native unpooled HTTP/2 path omitted the non-default HTTPS port from
`:authority`. The pinned Technitium service sent `peer.lab.example.com:8854`;
the Rust path sent only `peer.lab.example.com`. The
[frozen native FIN comparison](native-doh-fin-ca372bd6/README.md) retains that
original observation and the other upstream findings. Its client replies
matched; that match did not dispose of the incorrect authority.

The source correction gives the shared
[`RequestContext`](../../vendor/hickory-net/src/http.rs) a parsed HTTP origin
authority. HTTP/2 and HTTP/3 supply the endpoint's port, retain non-default
ports and bracket IPv6 literals. TLS continues to receive the host alone for
SNI and certificate verification. Parsing the authority once at connection
construction also removes its repeated parsing from every DNS request.
The query path, including any query string, is preserved.

The [live regression](../../crates/tdns-resolver/tests/doh_authority.rs) starts
six fresh loopback TLS/HTTP2 exchanges: DNS, IPv4 and IPv6 certificate identities
crossed with TLS 1.2 and TLS 1.3. The socket endpoint is deliberately separate
from the identity. It checks the peer's observed authority, host-only DNS SNI
(no SNI for IP identities), trusted certificate acceptance, query path and
completed DNS response. On unmodified source `24721e78` plus the new test,
the first exchange fails with the observed host missing its non-default port.
The corrected implementation passes all six exchanges. The preliminary build
that exhausted scratch space is retained as an environment failure, distinct
from this reproduced product failure.

Standalone vendored URI tests exercise default 443 and non-default ports,
DNS/IPv4/IPv6 authorities, invalid authority rejection and HTTP/3 request
construction. Those tests use a separately generated development-only lockfile;
the workspace lockfile and dependency requirements are unchanged. The live
regression uses the workspace's locked offline Rust 1.99.1 dependency graph.

The [new native daemon comparison](native-doh-fin-43209121/README.md) at `43209121` uses four fresh original and eight fresh Rust processes. All 84 client replies match, and all original/managed/unpooled authorities retain `:8854`. The locked offline workspace run passed 1,310 tests with zero failures and 16 ignored; workspace all-target Clippy and formatting passed. The [qualification record](../material-improvements/verification-43209121-doh-origin.json) binds the source, stock build, regression and retained logs. Current wider integration qualification remains open.
This source correction is intended to match the pinned original's authority;
it is not a request to approve an additional compatibility deviation. The
native upstream DO-bit and automatic FIN-replay findings remain separate and
open. HTTP/3 network interoperability, compiler-attributed decision coverage,
independent review and slice acceptance are not established by URI unit tests
or the HTTP/2 regression. The
[critical decision inventory](../../technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv)
keeps the added IPv6/default-port conditions and authority-error handling visible.

```sh
python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test doh_authority
python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test doh_forwarding --test doh_body_errors
```
