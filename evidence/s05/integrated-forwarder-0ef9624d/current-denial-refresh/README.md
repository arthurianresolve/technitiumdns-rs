# Archived current-source TTL-zero denial pair at `dff63aee`

Two fresh isolated daemon processes replay the frozen NXDOMAIN and NODATA
schedule against source commit `dff63aee4ff08dce90c99f4a14c3b6b12a508130`.
The pair retains client replies, upstream requests, process identities, raw
capture hashes, and the daemon executable digest. Its candidate reports and
pair record pass the original-fixture controls.

The integrated forwarder verifier keeps this historical pair separate from the
newer current-source pair. It checks the archive digest and validates the
export against its pinned capture without requiring the old daemon source to
match `HEAD`:

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
```

This refresh covers wire and upstream-work observations. The parent integrated
bundle's cache-publication reports remain tied to their original source and
build. The newer [current-source pair](../../denial-current-fde05d41/README.md)
is bound to the `fde05d41` runtime. Independent review remains pending.
