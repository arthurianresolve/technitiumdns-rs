# Source-zero ECS route refresh at `58463a79`

This revision-specific evidence group preserves the earlier
[source-zero chronology](../source-zero-routes/README.md) and its group digest.
It refreshes the 12 native route positions against capture source
`58463a7958621d7ae9fcf99a701f577da650caa3`. The stock and observer daemons
were built at `b941cd4b49d803d7fb03f820bbb4bcc6eb4776d7`; their pinned runtime
input manifests match the capture revision. The Python capture identity is
3.13.5.

## Coverage and result

The compressed [Rust report](rust-58463a79.json.gz) contains six stock and
observer route-position records, 192 Rust processes and 96 paired profiles.
The direct original reports cover legacy, default, conditional and native
positions. The [comparison](comparison.json) checks 384 paired client replies.
It records 96 address differences, 96 ECS differences, 192 DO differences and
144 cumulative peer-work differences. Stock and observer typed responses and
peer work agree; each native warm read adds zero peer queries.

The [parent comparison](parent-comparison.json) confirms eight common original
client replies across two processes. The previous compressed generations,
including `ee75756b`, remain present and are independently digest-pinned by the
offline verifier.

The current report digest is
`8c260f1f290ab8899b37c9c1eb0ebd71b5d8df3a73df5d7c2c78822b6139f7e3`. The
ordered direct-evidence group digest is
`d774f2c8c9396b7f2011c11d2219cbc75705768d55d7ac3f0bb2e6be39d41eb3`.

## Checks

```sh
python3 -B tools/reference/verify_source_zero_routes.py
python3 -B -m unittest discover -s tools/reference -p test_source_zero_routes.py
python3 -B tools/reference/verify_evidence.py
# Keep raw capture directories private. The audit root contains
# source_zero_routes-<role>-<position> directories for all ten direct captures.
python -B tools/reference/audit_source_zero_routes.py LOCAL_RAW_ROOT
```

The current-source verifier and archive-mode verifier both passed. The
independent raw audit passed all 290 trials. This refresh leaves compatibility
adjudication and independent review pending; it does not accept S05-ECS-001.
