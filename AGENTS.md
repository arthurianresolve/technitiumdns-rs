# technitiumdns-rs

- Use Rust edition 2024 and MSRV 1.99.1. Set `rust-version = "1.99.1"` under `[workspace.package]`, inherit it in each member and run locked CI on 1.99.1. Leave the host default toolchain unchanged.
- Start with the [architecture and slice plan](technitiumdns-rs/Technitium-Rust-Architecture.md). Complete S00 before production implementation. Treat the source audit and inventories as evidence of the pinned snapshots.
- Use project-owned, development-only reference capture and replay. Keep `rust-anything` out of the dependency graph, agent setup and CI. The Rust daemon must run independently of the C# reference.
- For each behaviour, link the slice and source to a stable case ID, compare the response and relevant state changes, and report any deviations separately. Keep expected results independent of the Rust output. Follow the [verification protocol](technitiumdns-rs/Technitium-Rust-Architecture.md#6-behavioural-verification).
- Check the [behaviour questions](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) for the active slice. Distinguish a measured zero from missing evidence. Close questions only with a reviewed answer and supporting observations. For a regression, link the failing and corrected runs or record the reproduction gap.
- For management API changes, follow the [S09 checks](technitiumdns-rs/Technitium-Rust-API-Checks.md). Run `python3 tools/check_api_plan.py` and supply `--server` on upstream review. Keep the optional `technitium` client outside the daemon and required CI.
- For critical Rust decisions, apply the [MC/DC rules](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md). Match observed pairs to actual Rust condition occurrences. Leave unsupported sites visible. Keep `rust-MCDC` optional and separate from the MSRV build.
- Link a [slice acceptance record](technitiumdns-rs/Technitium-Rust-Architecture.md#slice-acceptance-record) before marking a slice accepted. Reopen affected work when evidence becomes stale.
- Commit only reviewed synthetic fixtures. Keep credentials, raw captures, private deployment details and production configuration out of Git.
