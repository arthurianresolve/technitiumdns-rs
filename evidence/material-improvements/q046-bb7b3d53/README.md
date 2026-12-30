# Archived Q046 schema-7 pair at `bb7b3d53`

This directory preserves the former current Q046 candidate reports and
comparison without changing their bytes. Both captures bind to
`bb7b3d53292ae6d0cf2fddf07da2c3806aeb24c3`, use Rust 1.99.1 on Linux
x86-64, and retain the same default-feature resource lifecycle.

The pair maps 13 original fields, records 25 candidate-only fields, and
rejects 63 candidate plus 14 original controls. Independent review was pending.
It became historical when `dev` advanced to `988875aa37becc306dec7901a4b392d741da0dcf`,
changing captured runtime and lockfile inputs. The replacement pair is recorded
in [Q046-NATIVE-SOCKETS.md](../Q046-NATIVE-SOCKETS.md#current-schema-7-pair).

The captures remain unsigned and default-feature evidence. They do not close
DNSCrypt runtime ownership, signed-load cache residency, QUIC ownership,
structural coverage, independent review, or S01 acceptance.
