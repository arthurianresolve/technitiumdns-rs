# Unscoped iterative cache and unsupported ECS routes

Two stock and two observer runs exercised the frozen iterative signed and
unsolicited-ECS schedules on VM108. Runtime objects match `68700e9`. Each
run started 12 fresh resolver daemons, each with a live local authoritative
control. The four reports cover 48 resolver daemons and 48 authority controls.

[Stock A](stock-a.json) · [Stock B](stock-b.json) ·
[Observer A](observer-a.json) · [Observer B](observer-b.json)

Each run compares eight signed scenarios with cold, warm, CD, checked-again
and no-EDNS requests against the independent frozen observations. The
nonvalidating signature and peer-work differences remain explicit. Each run
also checks valid iterative controls and unsolicited scoped replies with
validation off and on. These schedules check 48 resolver replies per run.
They retain the peer's correlated serialized unsolicited-ECS control, failure
retention, a second socket client and refetch after failure expiry.

The observer pair adds 96 direct snapshots. Valid iterative answers publish
unscoped entries with the expected signature and validation partitions.
Warm and checked/CD reads select the recorded entry. Unsolicited scoped
answers publish no answer entry and retain one failure; the later retry
again rejects the invalid answer. Scope indexing, reserved byte accounting,
flight release and process identity are checked. The pool observation does
not inspect the recursor's internal delegation cache.

The separately built, locked Rust 1.99.1 daemon enables `dnscrypt` and
`tdns-resolver/fixture-roots`. Each run checks 12 startup rejections across
iterative/DNSCrypt, validation off/on and default/conditional/named route
positions. Iterative defaults and every DNSCrypt position reject ECS before
DNS readiness and make zero peer queries. Their ECS-disabled controls reach
DNS readiness. Conditional and named iterative targets reject the route
shape with or without ECS; they cannot be used as forwarding targets.

This establishes the current admission boundary. There is no supported
ECS-enabled iterative or DNSCrypt route to add to the private-ECS matrix.
The readiness controls do not measure DNSCrypt query/reply privacy or a
DNSCrypt certificate exchange. The
[later original and Rust capture](../do-signature/README.md) establishes
response DO for these schedules. Remaining ECS route/view combinations,
performance and independent approval stay open.

Run [the collector](../../../tools/reference/replay_iterative_cache_boundary.py)
twice per binary in fresh loopback-only namespaces, with a fresh observation
file for each run. Its wrapper reuses the frozen replay validators and live
authority control. The reports bind source, binaries, runtime objects and
the observer overlay. The [offline verifier](../../../tools/reference/verify_iterative_cache_boundary.py)
is included in the full evidence check. The initial collector attempt was
rejected because it expected the ECS error before the earlier iterative
forwarding-shape error. That attempt is excluded from these four reports.

The [isolated admission rebuild](admission-build.json) reproduced the recorded
optional-feature binary byte for byte in a fresh Cargo target. This checks
the build binding independently of the earlier shared target.
