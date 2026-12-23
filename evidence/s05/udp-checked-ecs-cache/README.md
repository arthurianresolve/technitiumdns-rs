# Signed UDP ECS: direct CD and checked cache state

Two stock and two observer runs repeated the independently frozen six-query
UDP schedule on VM108. Runtime objects match `68700e9`. Each run checks valid
and altered Ed25519 signatures in separate fresh daemons. Four CD requests
cover two /24 scopes; two checked requests then return to the first scope.
Each daemon also answers a live local-authority control.

[Stock A](stock-a.json) · [Stock B](stock-b.json) ·
[Observer A](observer-a.json) · [Observer B](observer-b.json)

All 48 resolver replies match the reviewed normalized observations, with
cumulative peer counts `[1,1,2,2,10,10]` and deltas `[1,0,1,0,8,0]` in each
scenario. The capture reuses the independent cryptography 43.0.0 verifier
to check peer packets, valid/altered signatures and exact client RRSIG linkage.
Client queries are the frozen original bytes, sent from `127.0.0.31`.
AD remains clear for CD; checked valid replies set AD, while checked altered
signatures yield SERVFAIL. The documented cold echo, EDE and peer-work
differences from Technitium remain pending decisions.

The observer pair adds 24 snapshots. The first CD request publishes the
left unchecked /24 entry, the third publishes the right unchecked entry,
and the fifth publishes a separate checked left entry. All three remain
present at the final read. Warm reads select the matching scope and checked
state by actual answer identity. Both scenarios retain zero entries in the
pool's separate failure map. The checked altered-signature SERVFAIL is
retained as an answer object in its checked partition. The observed
`validating` flag identifies route policy; it does not assert a secure verdict.

The [collector](../../../tools/reference/replay_udp_checked_ecs_cache.py)
binds runtime objects, binaries, source and the observer overlay. Raw packets
and temporary signing material stay outside Git. The
[offline verifier](../../../tools/reference/verify_udp_checked_ecs_cache.py)
requires no cryptography dependency and checks the normalized results,
publication sequence, scope index, byte accounting and selected entries.
Mutation controls reject changed peer work, merged validation partitions,
wrong warm selection and missing publication.

This closes the direct UDP metadata gap for this schedule. The
[route extension](../checked-ecs-routes/README.md) now repeats it over all 12
supported positions and both ECS families. [Signed scoped UDP](../signed-zero-denial/README.md)
and [encrypted denial](../encrypted-zero-denial/README.md) matrices cover their
separate schedules. Service load, remaining view combinations and independent
compatibility approval remain open.
