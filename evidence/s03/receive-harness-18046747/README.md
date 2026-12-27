# Historical UDP receive and truncation harness

The [replacement capture](../receive-harness-1e53ee8f/README.md) removes
the checkout-specific module path. The reports below remain pinned to their
original runtime and build directory.

Two independently compiled optimized harnesses exercised wildcard receive,
concrete receive and oversized-packet cases against runtime commit
`180467474af2d177b220b04471d573257b679f3e`. Each build runs all three cases
twice in isolated loopback-only namespaces. The [first](a.json) and
[second](b.json) reports contain twelve distinct process identities and
twelve reconstructed profiles. Their executable identities differ.

Both repetitions reproduce the source-derived receive and truncation pairs,
and each build rejects all seven negative controls. The harness overlay only
rebinds the module path to the captured adapter source. No daemon release or
accepted MC/DC credit is claimed. Independent review remains pending.
