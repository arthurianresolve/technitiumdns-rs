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
Mutations vary the client EDNS offer, server cap and response. The corpus
includes budget edges, a compressed SOA followed by a marker record, EDE,
service records with glue, and public synthetic DNSKEY/A replies carrying
ML-DSA-44 RRSIG records. The target checks negotiated length,
response correlation, TC and preservation of whole answer and authority
sections after reparsing. It uses the same vendored Hickory protocol crate
as the daemon.

```sh
FUZZ_CORPUS_DIR=$(mktemp -d)
python3 fuzz/seed_corpus.py --target udp_response_budget "$FUZZ_CORPUS_DIR"
cargo +1.99.1 fuzz run --fuzz-dir fuzz --sanitizer none udp_response_budget \
  "$FUZZ_CORPUS_DIR" -- -runs=10000 -max_len=8192 -seed=20261221
```

At candidate source commit `26504c2d3c0c852b87a98d08db473a23f0f8100a`, the
109-case synthetic corpus completed a fixed-seed MSRV run of 10,000 executions
and a separate nightly AddressSanitizer run of 100,000 executions without a
crash or sanitizer report. The [run record](../evidence/s03/udp-boundaries/fuzz-runs-26504c2d.json)
binds both commands, source inputs, toolchains and executable digests. The same 109 public UDP and TCP cases were replayed
through two pinned Technitium processes and Rust; all TCP bytes matched, while
80 UDP replies matched and 29 recorded compatibility differences remain
pending independent review. See the [MI-006 replay](../evidence/s03/udp-boundaries/README.md)
for the exact case list, source pins, observed differences and reproduction
commands. These bounded fuzz runs supplement the socket cases; they do not
establish conformance or exhaustive safety.

The [source-current DNSSEC socket comparison](../evidence/s03/udp-boundaries/DNSSEC-REGRESSIONS.md)
checks signed DNSKEY and A/RRSIG responses at three UDP budgets against two
pinned Technitium processes. All six UDP and TCP results match the fixture
oracle and Rust candidate. S07 transfer coverage and broader signed Q021 cases
remain separate follow-up work.

The [source-current MI-006 requalification at `32c54850`](../evidence/s03/udp-boundaries/requalification-32c54850/README.md)
repeats the 109-case two-original/Rust UDP/TCP schedule and both fuzz budgets.
It binds `fuzz/Cargo.lock`, native compiler identities, fuzzer binary digests
and complete-run log digests. The 27 EDE-priority and two no-EDNS glue
differences remain pending independent compatibility review.

Commit `5f8a1039` adds three minimized synthetic SVCB/HTTPS responses retained
from public-encoder fuzzing. The transport regression verifies that each
compressed response fits the offered 512-byte limit and preserves its complete
answer and glue byte-for-byte. The seed generator now adds these three records
to the 109 boundary seeds. They do not add pinned-original socket cases. The
source-bound [requalification at `19168fe9`](../evidence/s03/udp-boundaries/requalification-19168fe9/README.md)
repeats the 109-case two-original/Rust UDP/TCP schedule and both fuzz budgets
with the three retained seeds included. It verifies all four fuzzer binary and
completed-log digests. The 27 EDE-priority and two no-EDNS glue differences
remain pending independent compatibility review.

The latest source-bound [requalification at `d023ef45`](../evidence/s03/udp-boundaries/requalification-d023ef45/README.md)
repeats the 109-case unsigned schedule, adds six signed UDP/TCP boundaries,
and verifies 10,000 MSRV plus 100,000 AddressSanitizer executions over all
114 generated seeds. It records 109 exact unsigned TCP responses, 80 exact
unsigned UDP responses, the 27 EDE-priority and two no-EDNS glue differences,
and exact original/Rust/fixture matches for all six signed boundaries.
Independent review of the unsigned differences, S03 acceptance and S07
transfer coverage remain open.

## Early zones and private records

`legacy_zone` imports DZ2 and DZ3 under a 256-record budget. A successful
import must agree with the declared count, last SOA and disabled flag. A
smaller budget and a truncated final record must fail. DZ4 body import remains
unsupported. `private_rdata` selects ANAME, FWD or APP with the first byte.
Accepted records must round-trip semantically and produce a stable second
encoding, including unknown forwarder settings and extension bytes.

The migration seeds come from the reviewed S02 TSVs. The opaque RR has no
private decoder and is excluded from the private seeds. Run each target in a
fresh directory from the repository root with cargo-fuzz 0.13.2.

```sh
set -eu
for target in legacy_zone private_rdata dns_datagram udp_response_budget
do
    corpus=$(mktemp -d)
    python3 fuzz/seed_corpus.py --target "$target" "$corpus"
    cargo +nightly-2026-11-09 fuzz run --fuzz-dir fuzz --sanitizer address \
        "$target" "$corpus" -- -runs=100000 -max_len=65536 -seed=20261223
done
```

On 2026-12-23, the Linux x86_64 run against crate tree
`613e189257e2c0967dc5286740babf1ca485882e` completed all four budgets without
a panic or sanitizer report. The initial corpora contained 3, 5, 4 and 21
files respectively. These are bounded observations. The maximum length is
a fuzzer limit and does not imply that every length was generated.
