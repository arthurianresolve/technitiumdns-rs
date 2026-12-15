# S02 evidence in progress

Reviewed on 2026-12-15 UTC by Codex at
`9ea5df8038976c0bfff79f97bef0854c1d6dbaf6`. The Cargo lockfile SHA-256 is
`7058641dab20a392f50c3abfad4f6cca3edf56d66eaf1f3ea3f3e45456e1d67d`.
The target is Linux x86_64 on Rust 1.99.1 with the default workspace features.
S02 remains open.

| Area | Observed result |
| --- | --- |
| TTL conversion | The Rust implementation matched all 24 frozen S00 inputs and 26 separately captured boundary inputs in both debug and release. A fixed xorshift stream exercised 16,384 unsigned round trips, alongside the unit boundaries. Arithmetic on valid terms wraps explicitly. |
| Q021 preparation | Three independently constructed SOA layouts preserved both names, all five numeric fields, the advertised RDLENGTH boundary and the following A record. Reducing the SOA length by one byte failed decoding. Eighteen TXT responses exercise exact lengths just below, at and above prospective caps with or without EDNS. Real socket coverage remains due in S03. |
| Private and unknown records | The wire adapter preserves bytes and numeric types 65280, 65281, 65282 and 65003 on unsigned internal round trips. Public serialization rejects the three Technitium private types and retains opaque 65003. Typed private RDATA decoding and original reference byte comparison are still owed. |
| Decoder robustness | Truncated prefixes, trailing bytes and inputs over the DNS length limit fail. A deterministic byte mutation probe passed on the compressed SOA, uncompressed SOA and EDNS boundary seeds. Signed-message serialization remains a later transport and transfer concern. |
| Authority indexing | The reverse-label index chooses the closest registered ancestor, compares ASCII case without allocating at lookup, and checks label and name lengths. Wildcard and delegation response policy remain later work. |
| Legacy DZ | The read-only prefix probe recognizes versions 2–4 and the nested zone-info version. It bounds signed record counts where available without reading record bodies. Full legacy state replay and the deeper metadata branches remain open. |
| Build constraints | The lockfile audit passed. Hickory Proto 0.26.4 declares MSRV 1.88 and MIT or Apache-2.0. Only its `std` feature is requested. The daemon's dependency graph has no route to the testkit or the reference runtime. |

The initial EDNS fixture check compared the decoder's effective value directly
with the advertised CLASS field. It observed 512 for the raw value 400.
The corrected test independently asserts the original CLASS bytes and the
normalized minimum. [RFC 6891 section 6.2.3](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.2.3)

The actual TTL formatter uses two singleton conditions. The first is
`seconds == 0` before the unit loop. The other is `seconds >= size` inside
the loop. The planned `remaining > 0 || output.is_empty()` expression is
absent. The pinned Q007 outcomes cover zero and nonzero inputs, and vary which
unit sizes pass the second condition. Decision attribution and MC/DC remain
unmeasured. The legacy envelope separately dispatches on the magic marker,
outer version, nested version interval and count conversion and budget.

Verification used the locked build, format check, strict Clippy and workspace
tests, plus `cargo +1.99.1 test -p tdns-wire --release --locked --offline`,
`cargo +1.99.1 audit --deny warnings`, the offline API checker and the S00
evidence verifier. The [boundary reference manifest](ttl/reference.json)
records the independent C# capture commands and digests for the expected bytes.
