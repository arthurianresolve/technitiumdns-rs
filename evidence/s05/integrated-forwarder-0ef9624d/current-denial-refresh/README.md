# Archived current-source TTL-zero denial pair at `dff63aee`

Two fresh isolated daemon processes replay the frozen NXDOMAIN and NODATA
schedule against source commit `dff63aee4ff08dce90c99f4a14c3b6b12a508130`.
The pair retains client replies, upstream requests, process identities, raw
capture hashes, and the daemon executable digest. Its candidate reports and
pair record pass the original-fixture controls.

Verify this archived pair with:

```sh
python3 -B tools/reference/replay_native_ecs_zero_denial.py \
  --verify-export evidence/s05/integrated-forwarder-0ef9624d/current-denial-refresh
```

This refresh covers wire and upstream-work observations. The parent integrated
bundle's cache-publication reports remain tied to their original source and
build. The newer [current-source pair](../../denial-current-22c13e01/README.md)
is bound to `22c13e01`. Independent review remains pending.
