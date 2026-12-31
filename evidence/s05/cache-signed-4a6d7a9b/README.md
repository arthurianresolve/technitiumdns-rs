# Current signed UDP and iterative cache schedules

These normalized packages requalify the UDP checked ECS schedule and iterative
cache boundary on source `4a6d7a9b8aa61586164826ba08cf27ebabce6d17`. Both use
locked Rust 1.99.1 stock and observer daemon builds with two repetitions each.
The iterative package also binds a separately cleaned DNSCrypt-enabled
admission daemon build, including the build recipe and artifact manifest.

| Schedule | Distinct process IDs | Checks |
| --- | ---: | --- |
| Signed UDP checked ECS | 8 | Two scenarios, six correlated replies each, plus cache scope and checked/CD partition observations |
| Iterative cache boundary | 48 | Iterative signed and unsolicited response schedules, plus iterative/DNSCrypt ECS admission controls |

Capture artifacts and observer snapshots remain in ignored `.reference/`
workspaces. These packages contain the normalized reports used by offline
verifiers.
