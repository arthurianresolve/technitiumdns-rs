# S05-STALE-SCOPE: changed CNAME scope comparison

Status: **independent original-server, pre-fix Rust, and corrected Rust daemon pairs passed; adjudication pending**. The [frozen input](resolver-stale-cname-scope-inputs.json) and [normalized original report](resolver-stale-cname-scope-reference.json) use a synthetic loopback UDP forwarder, ECS enabled, and a 20-second stale window. No production DNS server was contacted.

| Step | Peer work | Original client reply | Direct cache observation |
| --- | ---: | --- | --- |
| Prime `198.51.0.0/16` | 1 | Old A `192.0.2.16`, TTL 1, ECS source/scope `/16` | Broad A `/16` fresh |
| After expiry, refresh from `198.51.100.0/24` | 2 | CNAME and terminal A, each TTL 30, ECS source/scope `/24` | Broad A `/16` and narrow CNAME `/24` both marked stale/expired; peer CNAME and terminal A TTL 0 |
| Hold a second `/24` refresh for 450 ms | 1 | Old broad A `192.0.2.16`, TTL 30, ECS source `/24` scope `/16`, **before** the peer reply | Both broad A and narrow CNAME still marked stale/expired before the lookup; the held peer later returned A `192.0.2.99` |

The original kept the stale broad A after the changed narrow CNAME and served it to the same `/24` client during the held follow-up. The [pre-fix native A report](resolver-stale-cname-scope-native-pre-fix-a.json) and [independent B report](resolver-stale-cname-scope-native-pre-fix-b.json) show the same old A `192.0.2.16` with TTL 30 and ECS source `/24`, scope `/16` before the held peer reply, with peer work `[1,2,1]`. Rust's immediate narrow CNAME and target A have TTL 0, versus the original's TTL 30; this is a separate TTL formatting difference. The exact schedule establishes a stale fallback for both servers, but not a source-dependent answer difference across two live client subnets. That historical packet pair did not inspect the Rust cache. The [current observer pair](cache-state/stale_cname_scope.json) now records the contradictory broad entry removal.

The native pre-fix pair used committed source `a108c8cec588e192b1fedc7c28347a89aa7ee1ec`, daemon SHA-256 `d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`, and distinct process IDs `236778` and `236951`. The normalized report SHA-256 digests are `c78939a188e8a22832e0ba4a8f5ec4f87cb9a41faa042569ff3af9f2ec77c020` and `0bba99d2b40d16bf68ec05e8cc3a9e26183fd339c048f9ef230ad1cb53bdcc84`. Five report controls and two pair controls rejected changes to the old A answer, peer work, early ordering, peer observer, committed source, executable digest and process identity. The ignored raw capture and build log are under `.reference/native-stale-cname-scope-runs/capture.t8EOjk/`. The prior strict attempt at source `77cdaa0` failed only because the comparator compared a Python tuple to a JSON list for ECS; its raw trace and failure remain under ignored `run.gsz186y0/`.

The final pair at committed source `8b9e22b` used two distinct .NET 10 processes `210996` and `211046`. The runner DLL SHA-256 was `42e049650c758fa2a07aa3b8e12a4bc7ee8f19d4d18b1cef5b2b86e0e07354e4`; the report SHA-256 is `83327332c84601a4d2c7d50c64edbbc5f54e8c98eb6e53233580748cbf911445`. The runner checked the four actually loaded assembly identities and SHA-256 digests against the S00/S04/BouncyCastle pins. The comparator checked exact client IDs and queries, typed client and peer answers, ECS source/scope, direct cache tags, distinct process IDs and committed source blobs; eight deliberate changes were rejected for their expected causes. Peer DNS IDs and UDP source ports were normalized. The source-pinned raw pair remains ignored at `.reference/resolver-stale-cname-scope-runs/run.fuyfLQ/`.

The first attempt at `e947506` failed at C# compile time because the standalone runner omitted a namespace import; its build log remains under ignored `run.TfQX8q/`. The next two-process attempt at `b29cb49` produced the same DNS observations but failed a provisional comparator check because the runner did not emit an explicit quiet-window zero field; both raw process traces and the comparator failure remain under ignored `run.vLhWAz/`. The final runner emits that field and the final comparator pins the measured original result. No Rust candidate output was used to set it.

## Corrected Rust candidate

The [corrected A report](resolver-stale-cname-scope-native-post-fix-a.json) and [independent B report](resolver-stale-cname-scope-native-post-fix-b.json) use the same frozen three-step schedule. The first two replies and peer work `[1,2,1]` are unchanged. During the held final peer request, Rust waits for the peer and returns the new A `192.0.2.99`, TTL 60, ECS source/scope `/24`. The original and pre-fix Rust returned the old broad A `192.0.2.16`, TTL 30, ECS source `/24`, scope `/16` before that peer reply. That corrected historical packet pair did not expose direct metadata. The [later stock/observer comparison](cache-state/README.md#direct-native-cache-observations) now supplies direct production-path state for this schedule.

The corrected pair is source-bound to `afdc5d86f2efb73eb373edf249a3ed626d86010f` and daemon SHA-256 `1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`. Its distinct process IDs are `252393` and `252558`; normalized report SHA-256 digests are `95d021ce9a9b4a3f525e7cc99cb01f3a210aba3b8e7facbebd708caad73adc43` and `736ac6d7558ab9e6ba4fcfdc80675b6d8201e94931bce2ce4038571053f169a5`. The comparator pins all typed peer requests and replies, the new client answer and reply ordering, and rejects seven report/pair mutations. The pre-fix pair remains verifiable with `--historical --compare`; neither report was overwritten. The ignored corrected raw/build records are under `.reference/native-stale-cname-scope-runs/capture.E2upxO/`. A provisional post-fix run was rejected by the old early-answer comparator as expected; its raw trace and failure remain under ignored `run.2_320u5q/`.

The state-level regressions in `crates/tdns-resolver/src/pool/tests.rs` failed before the Pool change (old broad entry survived and the CD shortcut chose stale narrow over fresh broad) and passed afterward. The corrected rule in `crates/tdns-resolver/src/pool.rs` removes only overlapping same-key-tuple *covering* scopes on positive, no-diagnostic, TTL-zero covering answers. It retains disjoint scopes, exact-source entries, nonzero overlap, and old entries on an empty or diagnostic reply. A separate CD change chooses a fresh checked scope before a stale checked scope under backoff. The failed and passing Rust 1.99.1 logs are preserved under ignored `.reference/native-stale-cname-scope-runs/pre-fix-focused-corrected.log` and `post-fix-focused-final.log`; all 144 `tdns-resolver` tests, strict Clippy and formatting passed after the change.

Reproduce in the isolated development environment:

```sh
bash tools/reference/capture_resolver_stale_cname_scope.sh
python3 -B tools/reference/compare_resolver_stale_cname_scope.py --report evidence/s05/resolver-stale-cname-scope-reference.json
python3 -B tools/reference/replay_native_stale_cname_scope.py --historical --compare evidence/s05/resolver-stale-cname-scope-native-pre-fix-a.json evidence/s05/resolver-stale-cname-scope-native-pre-fix-b.json
python3 -B tools/reference/replay_native_stale_cname_scope.py --compare evidence/s05/resolver-stale-cname-scope-native-post-fix-a.json evidence/s05/resolver-stale-cname-scope-native-post-fix-b.json
bash tools/reference/capture_native_stale_cname_scope.sh
```

`S05-STALE-SCOPE`, Q027 and integrated S05 review remain open. The corrected no-stale result intentionally differs from this original CNAME schedule. Independent adjudication and broader scope/validation matrix work remain pending; this case alone does not close either gate.

The [pinned-source selection review](cache-state/SOURCE-SELECTION.md) explains
why the original selects the broader bucket before checking freshness and
why the changed narrow CNAME does not invalidate that broad A. The source
explanation and current direct cache observations resolve those evidence
gaps without granting independent approval.
