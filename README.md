# technitiumdns-rs

Rust-native reimplementation project for Technitium DNS Server.

The [implementation plan](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) tracks S00–S15. Start with the [paired .NET reference build and TTL capture](technitiumdns-rs/Technitium-Rust-Architecture.md#s00-reference-build-and-first-capture) before production Rust work. The project targets Rust 2024 with MSRV 1.99.1.

Use the [decision coverage plan](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md) and [source-linked test areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) to design tests. Coverage is unmeasured.
