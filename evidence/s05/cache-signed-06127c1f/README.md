# Signed ECS and iterative cache replay at `06127c1f`

These results predate the resource reporting changes at `0dc9aa56`.
Run the offline checks in a detached checkout of `d0ce118c` to use the
matching runtime and verifiers. Current-source credit requires a new capture.

Each schedule ran twice on the stock daemon and twice on the cache observer
in fresh loopback namespaces on VM108. The [forwarder build](../integrated-forwarder-06127c1f/build.json)
identifies the stock fixture-root daemon and validation peer. The
[cache-state build](../cache-state-5d958d51/report.json) identifies the
observer and its overlay. Both producers have identical runtime inputs.
The [default-feature build](../cache-default-06127c1f/README.md) is separate.

| Schedule | Daemons | Direct cache snapshots | Result |
| --- | ---: | ---: | --- |
| [Private and public source controls](private-routes.json.gz) | 368 | 432 | 92 cases per run across UDP, DoT and DoH/2 |
| [TCP routes](private-tcp-routes.json.gz) | 168 | 168 | 42 cases per run with source and framing checks |
| [Additional routes](private-additional-routes.json.gz) | 184 | 184 | 46 cases per run covering named UDP and default encrypted routes |
| [Iterative boundary](iterative-cache-boundary.json.gz) | 48 | 96 | Signed and unsolicited ECS responses, local authority and separate startup controls |
| [Signed UDP](udp-checked-ecs-cache.json.gz) | 8 | 24 | 48 replies across two scopes, checking-disabled and checked reads, valid and altered signatures |

Across the 180 source and route combinations, private prefixes stayed off
the upstream wire, public controls reached the peer and warm reads required
no additional peer queries. Signed UDP peer deltas were `[1, 0, 1, 0, 8, 0]`
for each six-query sequence. Checked and unchecked entries stayed separate.
The [signature differences](../do-signature/README.md) and
[compatibility decisions](../COMPATIBILITY-ADJUDICATION.md) remain open.

## Reproduction

Use the [private](../../../tools/reference/replay_private_ecs_routes.py),
[iterative](../../../tools/reference/replay_iterative_cache_boundary.py) and
[signed UDP](../../../tools/reference/replay_udp_checked_ecs_cache.py)
collectors at `06127c1f`. Start each invocation in a fresh user and network
namespace with only loopback up. Record the parent namespace in
`TDNS_PRIVATE_PARENT_NETNS` for private routes and pass it as
`--parent-netns` for the other two. Use a unique
`TDNS_SYNTHETIC_CACHE_OBSERVATIONS` path and supply `--observer-source` only
for observer runs. The signed UDP capture used cryptography 43.0.0.
The iterative admission binary used a separate empty target directory,
Rust 1.99.1 and the locked offline features `dnscrypt,tdns-resolver/fixture-roots`.

Normalize the three private route groups using
[the exporter](../../../tools/reference/export_private_ecs_routes.py)
at `318d425a` with the matching `--variant`. Keep raw packets local. Place
`stock-a.json`, `stock-b.json`, `observer-a.json` and `observer-b.json`
under the schedule names above without the `.json.gz` suffix. Include
`admission-build.json` for the iterative group. The normalized files
reproduced all five compressed reports. Check them with
`python3 -B tools/reference/s05_cache_builds.py "$WORK"` or use
`--output "$NEW"` for a new collection. Check the pinned identities and rejection controls with
`PYTHONPATH=tools/reference python3 -B -m unittest test_s05_current_cache`.
On the matching runtime, run the three offline checkers with

```sh
PYTHONPATH=tools/reference python3 -B - <<'PY'
import verify_private_ecs_routes as private
import verify_iterative_cache_boundary as iterative
import verify_udp_checked_ecs_cache as udp
for name in ('private-routes', 'private-tcp-routes', 'private-additional-routes'):
    print(name, private.verify(private.FOLDER.parent / name))
print(iterative.verify(), udp.verify())
PY
```
