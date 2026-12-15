# technitiumdns-rs

- Minimum supported Rust version (MSRV): 1.99.1. Use Rust edition 2024.
- When establishing the Cargo workspace, declare `rust-version = "1.99.1"` under `[workspace.package]` and inherit it in every workspace package. Test on Rust 1.99.1 in CI.
- Do not change the host's default Rust toolchain. Use explicit toolchain selection for validation.
- Treat the five documents in `technitiumdns-rs/` as the implementation baseline; complete S00 before production implementation.
- Keep the implementation audit documents local until public distribution is explicitly approved. Do not commit credentials, private deployment details, or production configuration.
