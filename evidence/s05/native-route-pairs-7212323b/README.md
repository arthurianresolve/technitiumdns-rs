# Native resolver route pairs at `7212323b`

The integrated replay previously stopped at the `a15ba75` cap-zero
record because the daemon sources had changed. Three separate lists
selected the current comparisons. Each refresh now appends one complete
set in the [route verifier](../../../tools/reference/verify_native_route_pairs.py).
It checks the six reports together and replays the original controls.
The prior records remain pinned to their own sources.

| Case | Independent observations |
|---|---|
| S05-ECS-001, [zero cap A](cap-zero-a.json) and [B](cap-zero-b.json) | With no client ECS, the peer and client saw none. An explicit /24 produced upstream /0. Rust echoed /24 on both replies. The pinned original returned source zero cold and /24 warm. Both used one cold request and zero warm requests. |
| S05-ECS-001, [unsolicited ECS A](iterative-ecs-a.json) and [B](iterative-ecs-b.json) | Both validation modes returned SERVFAIL without AD or ECS on the unsolicited option. The second client caused no peer work. After failure expiry the leaf was queried once. The original observation of warm reuse remains a separate compatibility finding. |
| S05-NEG-MINIMIZED-001, [denials A](iterative-nxdomain-a.json) and [B](iterative-nxdomain-b.json) | Each pass exercised 36 scenarios in five phases. All 360 replies and the upstream counts passed, including absence of extra work on warm reads. Nine mutation controls were rejected. |

The ordinary release daemon supplied the zero-cap pair. The iterative
pairs shared a separate release build with `tdns-resolver/fixture-roots`
and a validation peer built from the same resolver-spike tree. An initial
attempt to run iterative fixtures on the ordinary daemon failed at startup.
It contributed no observations. Both full passes used fresh private
loopback namespaces and distinct processes. No change to production DNS
behavior or independent acceptance follows from this replay.

Run `python3 -B tools/reference/verify_native_route_pairs.py` offline.
For fresh observations on a clean Linux checkout, use
`bash tools/reference/capture_native_route_pairs.sh` with the locked
Rust 1.99.1 dependencies cached. The script keeps all attempts under
`.reference` and checks the same three pairs before reporting the output
directory. Review only the six normalized JSON files. After review, place
them in a revision-specific directory under `evidence/s05`. Pin the
ordered group digest with its full source commit in `COHORTS` and add
the directory to the campaign inputs. The digest covers the SHA-256
checksum lines with repository-relative names in pair order, A then B.
