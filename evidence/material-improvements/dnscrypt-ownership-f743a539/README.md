# DNSCrypt observations before persistent-cache integration

This pair used the actual daemon and observer built at
`f743a539c4e8fc8a115b77e925ca8eafe36ef560`. Daemon PIDs 1405032 and 1405292
each supplied seven lifecycle samples in separate loopback-only namespaces.
All lifecycle, wire, payload and listener assertions passed. The [manifest](manifest.json)
and [build record](build.json) preserve the original identities and hashes.

The subsequent MI-039 runtime change reopened current qualification. These
artifacts remain unchanged and verify with `--archive`; the strict current
guard rejects them. The [fresh pair](../dnscrypt-ownership-v2/README.md) records
the physical rebuild and new executions after that change. Original-counterpart,
independent-review and slice-acceptance gaps remain open for both pairs.
