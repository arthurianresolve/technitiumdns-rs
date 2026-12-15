# S04 outbound feed HTTP transport

The project-owned adapter bounds the complete response, including chunked
bodies and stalled reads. `reqwest` 0.13.5 provides HTTP/1.1 framing, TLS and
connection reuse on the existing AWS-LC `rustls` provider. Its enabled
features use the platform trust verifier. `httpdate` 1.0.3 parses and formats
conditional request dates. Both publish MIT or Apache-2.0 licences, with
stated minimum Rust versions 1.85 and 1.56 respectively. The lockfile retains
the established `wasm-bindgen` and `bumpalo` versions. Target-specific graph
and crate notices are checked by the existing build and package workflow.
[Reqwest 0.13.5 release](https://github.com/seanmonstar/reqwest/releases/tag/v0.13.5) · [HTTP date crate](https://docs.rs/crate/httpdate/1.0.3)

The first dependency resolution selected `webpki-root-certs` 1.0.9 and
failed RustSec audit on `RUSTSEC-2026-0383`. The fixed lockfile selects
1.0.10 through `rustls-platform-verifier` 0.7.0. The dependency appears in
the all-target graph. The tested Linux target uses platform roots and has
no `webpki-root-certs` edge. The post-update lockfile passed RustSec audit.
[RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0383.html)

The adapter requests identity encoding, accepts authenticated HTTPS and uses
an explicit connection-to-body deadline. It rejects credential-bearing URLs,
compressed bodies and redirects. Reqwest default features are disabled. The
adapter disables implicit retries and environment proxy discovery so a fetch
has an attributable peer and one HTTP result. Cross-origin redirects and
compression are outside this first adapter's tested compatibility scope.

The loopback checks independently read the actual conditional header and
exercise 200, 304, 302, 503, truncated content, fixed and chunked byte limits,
and a partial body stalled past its deadline. HTTPS coverage rejects an
untrusted certificate and a trusted certificate for the wrong name, then
accepts the same intended host with its test trust anchor. The error returned
for a stalled request excludes the URL. Tests make no external service calls.

```sh
cargo +1.99.1 tree -p tdns-transport --locked --offline --target x86_64-unknown-linux-gnu -i reqwest -e features
cargo +1.99.1 test -p tdns-transport --locked --offline --lib feed::tests
cargo +1.99.1 test -p tdns-transport --test feed --locked --offline
cargo +1.99.1 audit --deny warnings
```
