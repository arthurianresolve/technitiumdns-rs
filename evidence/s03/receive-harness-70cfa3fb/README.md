# UDP receive and truncation replay across checkouts

The [earlier capture](../receive-harness-30cd01f2/README.md) verified in
its original checkout. Auditing the same raw profiles from another checkout
found zero matching receive sites. LLVM recorded the build directory,
while the checker looked for the adapter under the audit directory.

At `70cfa3fb`, the collector checks the exact LLVM filename against the
Cargo artifact's harness directory and the checked Rust module binding.
It verifies the local adapter and harness bytes separately. A different
capture directory, wrong manifest or invalid source index fails the check.

[Build A](a.json) and [build B](b.json) each ran wildcard, concrete and
truncated cases twice. Both rejected seven controls. The audit reconstructed
all 12 isolated profiles in the original checkout and again from copies
after the producer checkout moved. Both builds reproduced the receive and
truncation observations at `udp_destination.rs:52:12` and `121:16`.

Use the [capture commands](../receive-harness-1e53ee8f/README.md). To check
relocation, copy the two run directories and invoke the raw audit from a
second checkout of the same revision. The two candidate pairs await
independent review. They grant no accepted MC/DC or daemon release credit.
