# Isolated DNS datagram fuzz targets

This development-only Cargo workspace exercises `tdns-wire::Datagram` with
arbitrary DNS payloads. It reaches the bounded decoder, opaque/private record
iterators and unsigned internal encoder. Errors are allowed; a panic or sanitizer
failure is a finding. The four seeds in `seed_corpus.py` are synthetic: an A
query, an ECS query, a compressed A response and a private ANAME response.
No reference capture or production traffic is used.

From the repository root, using `cargo-fuzz` 0.13.2:

```sh
FUZZ_CORPUS_DIR=$(mktemp -d)
python3 fuzz/seed_corpus.py "$FUZZ_CORPUS_DIR"
cargo +1.99.1 fuzz run --fuzz-dir fuzz --sanitizer none dns_datagram \
  "$FUZZ_CORPUS_DIR" -- -runs=10000 -max_len=4096 -seed=20261217
```

The checked-in **separate** `fuzz/Cargo.lock` pins the fuzz dependencies. The
fuzz dependency and its artifacts do not enter the production workspace,
required CI, or the Rust daemon. `--sanitizer none` permits this bounded run on
Rust 1.99.1; an AddressSanitizer campaign requires a separate nightly toolchain.
Neither run changes the host default toolchain. A bounded run is a crash check,
not conformance or proof that every wire input is safe. The clean temporary
corpus and fixed fuzzer seed make the bounded run repeatable. Retain any crash under
ignored `fuzz/artifacts/` and add a focused regression before fixing it.

## Public UDP response budget

`udp_response_budget` exercises `S03-UDP-002` at the public response encoder.
Mutations vary the client EDNS offer, server cap and response. The synthetic
corpus includes budget edges, a compressed SOA followed by a marker record,
EDE and service records with glue. The target checks negotiated length,
response correlation, TC and preservation of whole answer and authority
sections after reparsing. It uses the same vendored Hickory protocol crate
as the daemon.

```sh
FUZZ_CORPUS_DIR=$(mktemp -d)
python3 fuzz/seed_corpus.py --target udp_response_budget "$FUZZ_CORPUS_DIR"
cargo +1.99.1 fuzz run --fuzz-dir fuzz --sanitizer none udp_response_budget \
  "$FUZZ_CORPUS_DIR" -- -runs=10000 -max_len=4096 -seed=20261221
```

At source commit `cd2bcac`, the synthetic corpus and fixed-seed command
completed 10,000 executions without a crash. This bounded result supplements
the socket cases; it does not establish conformance or exhaustive safety.
