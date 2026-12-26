# Wildcard UDP across two interfaces

`S03-UDP-DEST-002` extends Q045 with two independent veth links and two client
network namespaces. Both server links use **`fe80::53`**; both clients use
**`fe80::1`**. Interface scope must select the correct link. IPv4 uses the
documentation networks `192.0.2.0/24` and `198.51.100.0/24`.

The [source-pinned report](report.json) records two fresh namespace captures
at `a46a1dc3249351dcfbffa5a053fa866777b934f3`. Its runtime crates tree is
`62b1b20fba39d47aede4d9816b184aaf7ba31d4e`, unchanged from the transport-counter
implementation. The default-feature daemon was built offline and locked with
MSRV 1.99.1, using development optimization and no debug information. Its digest
is `9af6ed9661b9b80e6f2a8374b9acfe73e8a3b4a47695b983031470a179c180e9`.
Each running daemon's executable was hashed through `/proc/PID/exe`.

## Pinned-original comparison

The [paired Q045 report](paired-interface-report.json) adds two captures of
the pinned C# server and two of the Rust daemon on this same two-interface
topology. It verifies all 32 client replies against independently constructed
DNS bytes and compares the 16 reference/Rust response pairs. All pairs match.
The C# original preserved all eight IPv4 reply endpoints. On IPv6, all eight
replies used an ephemeral source port: seven came from `fe80::53`, and one
came from `fe80::f830:f1ff:fe7e:500d`. All eight retained the receiving
interface scope. Each original IPv6 phase logged four failures binding the
unscoped `[fe80::53]:54053` socket. Its controller recorded separate IPv4
destination counts and one combined IPv6 destination count of four. Rust
preserved all 16 source endpoints, including all eight scoped IPv6 replies;
its counters ended at four receives, dispatches and replies per phase, with
all other UDP counters zero. Every process shut down and released both UDP and
TCP rebinding.

The C# forwarder adds an EDNS OPT record advertising a 1232-byte UDP payload
to upstream requests; Rust forwards without that addition. DNS byte parity in
this comparison therefore covers client-facing responses. The observed
alternate C# source address is retained as a result. Its cause is not
established. Raw observations remain local under
`/dev/shm/s03-refresh-4ca5ab89.qurqcQ/q045`; the submitted report stores their
SHA-256 digests and normalized observations, not the raw files. The offline
checker validates the report and, when given `--raw-dir`, independently
revalidates each local capture against it, including timestamped C# bind-failure
logs for both address families. Q045 independent review and S03 acceptance
remain open.

## Requalification after encrypted pool lifecycle changes

The [additional source-pinned report](report-after-doq-lifecycle.json) reran the
complete schedule at `0929a981e8c0ff6c7cc74953179b7bd8f82dd8f6`. Its runtime
crates tree is `f9073c42ff6c2e2054decddcbcc436f891c43cd9`, with lockfile SHA-256
`91500218b9fb880948ab4d3c598e52346946ca56e207fc694046b3461127fc4a`.
The default-feature MSRV 1.99.1 daemon digest is
`f8342803b592a66720922b6ca6abb348849d16dde8955bc0138c393fad7bb790`.
The report records the compiler, artifact profile, build environment and the
executables observed through `/proc/PID/exe`. Raw captures remain in
`.reference/multi-interface-udp-doq-lifecycle`.

All sixteen prescribed replies passed again across four fresh daemons. Both
completion orders and interface identities passed, exact UDP counter deltas
matched, cleanup passed and all seven controls were rejected. Ten verifier unit
tests now exercise both submitted records, including substituted binaries,
repeated processes, false approval and invalid packet data. The main verifier
checks both pinned records, then rejects the stale S05 waiter retry runtime
snapshot. This refresh grants functional credit for this schedule only. Q045
independent review, current critical mappings and measured coverage remain open.

## Observed result

All **16 replies** passed across four fresh daemon processes. Each family and
repetition runs both completion orders:

1. Link 0 starts an uncached query held at the controlled upstream. Link 1
   receives its configured listener-group TXT answer before that query is
   released. The held client's socket is checked for an early reply, then the
   upstream supplies a prescribed A record.
2. Link 1 is held and link 0 receives the immediate policy answer.

Every client reply came from the queried address and listener port. IPv6 source
scope matched the client's receiving interface. Both scoped listener groups
selected correctly despite identical link-local addresses. The DNS checker
validates identity, question, owner, section counts, record type/class and complete
RDATA. It records flags and TTLs; this is not a full pinned-original wire comparison.

Each daemon began with all UDP counters zero and finished with exactly four
received, dispatched and replied events. Every other UDP event remained zero.
The run checked clean shutdown and immediate UDP/TCP rebinding. Successful
requests and prescribed upstream work provide positive observer controls; the
[counter fault cases](../TRANSPORT-COUNTERS.md) separately exercise missing packet
information and failed transmission.

The existing runtime already supported this requested topology. **No additional
UDP runtime change was necessary.** This result does not cover duplicate IPv4
addresses, policy routing, interface removal during a reply, hardware offload or
non-Linux wildcard listeners.

## Reproduction and verifier controls

From a clean source/tool checkout with Linux user/network namespaces and
`iproute2` available:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  python3 -B tools/transport/multi_interface_udp.py capture .reference/NEW-CAPTURE
python3 -B tools/transport/multi_interface_udp.py verify \
  evidence/s03/multi-interface-udp/report.json
python3 -B -m unittest discover -s tools/reference -p test_multi_interface_udp.py
python3 -B tools/transport/check_paired_interface_udp.py
python3 -B -m unittest discover -s tools/transport -p 'test_paired_interface_udp.py'
```

`NEW-CAPTURE` must not exist. The controller creates private namespaces before
any network setup. Raw synthetic wires, configurations, build output and process
logs stay in `.reference`; the submitted report contains the reviewed structured
observations and raw-observation digests. The retained capture for this report is
`.reference/multi-interface-udp-source-pinned`.

Seven mutations were rejected: dropped interface scope, swapped listener group,
absent hold observation, changed completion order, a lost reply counter, reused
initial counters and shared client namespaces. Five unit tests also check the
complete pinned record, binary substitution, repeated process identities,
fabricated approval, and malformed/trailing DNS answer data. All passed.

The main evidence verifier invokes this check before the legacy runtime guard.
It then rejects the old integrated-forwarder runtime snapshot, as described in
the [counter freshness record](../TRANSPORT-COUNTERS.md#evidence-freshness).
Separately, all **983 offline tests passed** in a detached snapshot of
`28f672adbb2509879a6e9a3d871919f08fb17f18`, validating the complete pre-counter
evidence within its recorded source scope. That result grants no coverage to
the changed runtime.

## Independent review remains open

Q045 and deviation `S03-UDP-LINK-LOCAL` remain pending. A reviewer still needs to
assess the original link-local source difference, these topology and observer
contracts, and current release/source mapping. This campaign supplies functional
candidate evidence, without MC/DC pairs, exclusions or a coverage percentage.
The paired report records the pinned C# observation and endpoint variation;
independent review and structural coverage work remain outstanding.

## Current client-admission runtime refresh

A third source-pinned campaign at `1773846f0769d4642aa1a82e06cb0e51c7d38d47`
repeated the same topology and schedule after shared encrypted-client admission.
The [submitted record](report-after-client-admission.json) passed all 16 reply
checks, four fresh daemon processes, both completion orders, scoped IPv6
identity, listener policy, exact UDP counter deltas, clean shutdown and rebinding.
All seven mutation controls passed. It used the ordinary Rust 1.99.1 default
feature daemon; the binary digest is retained in the record. Raw observations
and build output remain under `.reference/multi-interface-udp-admission-refresh`.
No runtime or observer change was necessary. The verifier checks all three
records, and the same five unit controls apply to each cohort. These functional
observations do not supply MC/DC pairs, an original two-interface comparison or
independent Q045 approval.
