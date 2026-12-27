# Transport harness replay after the signature-expiry correction

After the [previous run](../receive-harness-d91aae8d/README.md),
we repeated the harnesses at `a7330b6f`. For each harness, two independent
optimized builds ran in
isolated Linux network namespaces. The raw LLVM audits reproduced all 40
profiles. The UDP audit ran from a separate checkout. The egress and
listener audits used the producer checkout.

| Harness | Profiles | Candidate condition pairs | Previous evidence |
| --- | ---: | ---: | --- |
| UDP receive and truncation [A](a.json) and [B](b.json) | 12 | 2 | [Relocation check](../receive-harness-70cfa3fb/README.md) |
| Egress deadline and TLS policy [A](../release-harness-current-a7330b6f/a.json) and [B](../release-harness-current-a7330b6f/b.json) | 8 | 4 | [Earlier builds](../release-harness-current-30cd01f2/README.md) |
| Listener TLS [A](../listener-tls-current-a7330b6f/a.json) and [B](../listener-tls-current-a7330b6f/b.json) | 20 | 4 | [Handshake mapping](../LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) |

All ten pairs await independent review. There is no accepted MC/DC or
daemon release coverage credit. These runs do not qualify the separate
transport inventory, admission options or listener profile campaigns.

The listener reports use `<capture>/Cargo.toml` for the temporary manifest
path in the recorded Cargo arguments. The manifest, build log, binary and
profile digests are unchanged. Raw captures and generated keys stay local.

Run the offline checks from the repository root with Git history available.

```sh
python3 -B tools/reference/verify_s03_receive_harness.py
python3 -B tools/reference/verify_s03_release_harness.py
python3 -B tools/reference/verify_s03_listener_tls_harness.py
```
