# Native DoT ECS candidate regression

Case `S05-ECS-001` now includes an end-to-end native DoT forwarding regression in `crates/tdnsd/tests/resolver_encrypted_ecs.rs`.

The test starts a local TLS peer with a generated certificate and runs `tdnsd` with that certificate trusted through the child process's `SSL_CERT_FILE`. The resolver is configured for DoT, a DNS TLS name, and ECS. It verifies:

- A client ECS `/32` is capped to `/24` on the authenticated DoT request.
- The peer's `/24` response scope reaches the client without changing the client's source prefix.
- A second client in the same `/24` receives the scoped cached answer with its own ECS address and no second DoT query.
- The test server and daemon use only loopback sockets and generated synthetic records.

The focused test passed with Rust 1.99.1. This is candidate-only evidence. There is no pinned-original native DoT ECS capture yet, and the deviation remains pending independent review. DoH ECS remains rejected until an equivalent encrypted-path regression is available.
