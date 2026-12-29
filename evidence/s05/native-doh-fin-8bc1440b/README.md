# S05-FORWARD-003 native HTTPS FIN replay

Changing the S04 feed pins in the shared capture input
`tools/reference/reviewed_evidence.py` invalidated the previous FIN replay.
At `8bc1440b`, four original-server observations were frozen before the
eight Rust processes started. Each combination of TLS 1.2 or 1.3 and
managed or unpooled Rust forwarding ran twice in independent namespaces.
The original runs used the pinned .NET 10.0.16 runner. The [stock build](../native-doh-fin-7547fce7/build.json)
at `1e94fd09` had the same runtime inputs. Both executable hashes were
checked before and after the runs. Paths in the [execution record](execution.json)
are normalized.

All [84 replies](comparison.json) matched. Every peer observed four POSTs,
one FIN and the configured non-default port. Upstream DNSSEC OK was clear
on the original and set on Rust. This difference remains open for review.
These trials cover the native routes only. They grant no acceptance,
load or decision coverage credit.
