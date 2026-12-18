# S05-STALE-SCOPE: changed CNAME scope on the pinned original

Status: **two independent original-server processes passed; Rust comparison and adjudication pending**. The [frozen input](resolver-stale-cname-scope-inputs.json) and [normalized report](resolver-stale-cname-scope-reference.json) use a synthetic loopback UDP forwarder, ECS enabled, and a 20-second stale window. No production DNS server was contacted.

| Step | Peer work | Original client reply | Direct cache observation |
| --- | ---: | --- | --- |
| Prime `198.51.0.0/16` | 1 | Old A `192.0.2.16`, TTL 1, ECS source/scope `/16` | Broad A `/16` fresh |
| After expiry, refresh from `198.51.100.0/24` | 2 | CNAME and terminal A, each TTL 30, ECS source/scope `/24` | Broad A `/16` and narrow CNAME `/24` both marked stale/expired; peer CNAME and terminal A TTL 0 |
| Hold a second `/24` refresh for 450 ms | 1 | Old broad A `192.0.2.16`, TTL 30, ECS source `/24` scope `/16`, **before** the peer reply | Both broad A and narrow CNAME still marked stale/expired before the lookup; the held peer later returned A `192.0.2.99` |

The original kept the stale broad A after the changed narrow CNAME and served it to the same `/24` client during the held follow-up. This demonstrates a fallback and peer-work consequence for the exact schedule. It does not show a source-dependent answer difference across two live client subnets, nor does it establish the intended Rust response or direct Rust cache state.

The final pair at committed source `8b9e22b` used two distinct .NET 10 processes `210996` and `211046`. The runner DLL SHA-256 was `42e049650c758fa2a07aa3b8e12a4bc7ee8f19d4d18b1cef5b2b86e0e07354e4`; the report SHA-256 is `83327332c84601a4d2c7d50c64edbbc5f54e8c98eb6e53233580748cbf911445`. The runner checked the four actually loaded assembly identities and SHA-256 digests against the S00/S04/BouncyCastle pins. The comparator checked exact client IDs and queries, typed client and peer answers, ECS source/scope, direct cache tags, distinct process IDs and committed source blobs; eight deliberate changes were rejected for their expected causes. Peer DNS IDs and UDP source ports were normalized. The source-pinned raw pair remains ignored at `.reference/resolver-stale-cname-scope-runs/run.fuyfLQ/`.

The first attempt at `e947506` failed at C# compile time because the standalone runner omitted a namespace import; its build log remains under ignored `run.TfQX8q/`. The next two-process attempt at `b29cb49` produced the same DNS observations but failed a provisional comparator check because the runner did not emit an explicit quiet-window zero field; both raw process traces and the comparator failure remain under ignored `run.vLhWAz/`. The final runner emits that field and the final comparator pins the measured original result. No Rust candidate output was used to set it.

Reproduce in the isolated development environment:

```sh
bash tools/reference/capture_resolver_stale_cname_scope.sh
python3 -B tools/reference/compare_resolver_stale_cname_scope.py --report evidence/s05/resolver-stale-cname-scope-reference.json
```

`S05-STALE-SCOPE`, Q027 and integrated S05 review remain open until a matched Rust packet/cache-state comparison and independent policy review establish whether broad stale invalidation should differ from this original behavior.
