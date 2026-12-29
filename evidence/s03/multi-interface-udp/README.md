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

The [Q045 review handoff](../Q045-REVIEW-HANDOFF.md) links both case IDs to
the approved deviation, source-pinned reports, raw replay locations and
independent review conditions.

The [historical paired Q045 report](paired-interface-report.json) records two
captures of the pinned C# server and two of the Rust daemon at candidate
`4d2ce223`. The [Q045 report at `b044931f`](paired-interface-report-current.json)
repeats the schedule at `b044931fd6912fa75f27f77ed92fe4e980f9dc65`. Both
reports verify 32 client replies against independently constructed DNS bytes
and compare all 16 reference/Rust response pairs. Every pair matched.

The `b044931f` candidate was built with `cargo +1.99.1 build --locked --offline
--bin tdnsd`, default features, `CARGO_INCREMENTAL=0` and
`CARGO_PROFILE_DEV_DEBUG=0`. It used Rust `1.99.1` for
`x86_64-unknown-linux-gnu`, lockfile SHA-256
`91500218b9fb880948ab4d3c598e52346946ca56e207fc694046b3461127fc4a`, and
binary SHA-256
`d9537bb8528918195d68447c384214d6f0c22e0d363f3081afa9e627c69ffea5`.

Across both cohorts, C# preserved all eight IPv4 reply endpoints per cohort.
All eight IPv6 replies per cohort used ephemeral source ports and retained the
receiving interface scope. Four unscoped `[fe80::53]:54053` bind failures were
logged in each original IPv6 phase. The historical cohort used `fe80::53` for
seven replies and `fe80::f830:f1ff:fe7e:500d` once. The `b044931f` cohort used
`fe80::53` for five replies and other link-local addresses for three. This
run-to-run source variation is recorded row by row; its cause is unknown. The
C# controller reported two distinct IPv4 destination rows and one **unscoped**
IPv6 row with count four per phase. It did not report separate IPv6 counts by
interface.

Rust preserved all 16 source endpoints per cohort, including all eight scoped
IPv6 replies. Each paired Rust phase ended with four `received`, `dispatched`
and `replied` events and zero for the other 23 version-1 UDP event keys. These
are process-wide transport counters, not destination-keyed counts. Direct
destination-keyed Rust counts remain supported by the separate
`S03-UDP-DEST-001` ingress probe. The opposite-group listener policy in this
paired schedule checks policy isolation through the required forwarded work;
explicit positive TXT listener-group controls remain in the
[Rust-only client-admission requalification](report-after-client-admission.json).
Every process shut down and released both UDP and TCP rebinding.

The C# forwarder adds an EDNS OPT record advertising a 1232-byte UDP payload
to upstream requests; Rust forwards without that addition. DNS byte parity in
this comparison therefore covers client-facing responses. Each checked-in
report is pinned by its exact SHA-256 in the offline verifier (historical:
`dc1918dc30ca1360a89e17e15e7792f6d509f9d82ebd849f7f51c9894e8ffdc8`; `b044931f`:
`4b85b149ba120fbe3f3cb4fae2dc981b936f28ecc5f891f16dbcf2aa22c2a139`). The `b044931f`
captures also bind both harnesses, the C# source and project, probe assembly, .NET host,
Rust executable, and complete versioned UDP counter event set. Raw captures
and C# logs are retained outside Git in this checkout under
`.reference/q045-evidence/4ca5ab89-historical/` and
`.reference/q045-evidence/current-b044931f-paired/`; each directory has an
`archive-manifest.json` with file hashes. The historical manifest SHA-256 is
`231b54928c7273a32d01f3afdeb088f3cd2df120be4c03edf5abc2b3c4df76e0`, and the
`b044931f` manifest SHA-256 is
`b0cbd624aeedafc0d3eebbee91d7ef942a8411cd4df02401e959c050dc0ee566`. Supply
the corresponding directory to `--raw-dir` to replay the raw-to-report
reconciliation. The later deviation disposition is in
[`Q045-DEVIATION-DISPOSITION-REVIEW.md`](../Q045-DEVIATION-DISPOSITION-REVIEW.md);
Q045 coverage and S03 acceptance remain open.

## Connection pool documentation at `a286832d`

Two [new Rust repetitions](paired-interface-report-current-a286832d.json)
matched all 16 retained original client replies. All 16 Rust endpoints
and eight scoped IPv6 sources were exact. The original, build settings
and schedule are the same as in the preceding `40e09723` comparison.
The daemon digest and process observations are specific to this build.

## Rust candidate requalification at `40e09723`

The [paired report](paired-interface-report-current-40e09723.json) uses the
`e0250dfb` daemon sources and a new locked, offline Rust 1.99.1 development
build with incremental compilation and debug information disabled. Two
fresh Rust captures repeated both reply orders on two links. The original
raw observations from the `b044931f` cohort passed their pinned comparison
before reuse. All 16 client-facing DNS response pairs matched. Rust kept
all 16 source endpoints, including eight scoped IPv6 endpoints. Both actors
shut down and released their sockets in all eight phases.

The original IPv6 ports were ephemeral. Five replies used `fe80::53`
and three used other link-local addresses. The reason for that variation
remains unknown. Run `python3 -B tools/transport/check_paired_interface_udp.py`
to check all five pinned reports. Coverage and S03 acceptance remain open.

## Rust candidate requalification at `0ffdc971`

The [new report](paired-interface-report-current-0ffdc971.json) binds two
fresh Rust repetitions to `0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee` and
the Rust 1.99.1 locked default-feature build. It reuses the C# raw runs from
the `b044931f` cohort; it is a candidate refresh, not a new original
server capture. All 16 cross-actor DNS response pairs still match, and Rust
preserved every queried endpoint, including all eight scoped IPv6 replies.
The original observations remain five `fe80::53` replies and three alternate
link-local addresses, with all eight IPv6 reply ports ephemeral and all eight
scopes retained. The candidate report SHA-256 is
`eb6ea29fa333786ebc79d9c0967e56b6871240b207e81b89107eb9fe5923a307`.
Private raw runs remain under
`.reference/q045-evidence/current-0ffdc971-paired/`. The deviation has a separate
[approval](../Q045-DEVIATION-DISPOSITION-REVIEW.md). Measured coverage and S03 acceptance remain open.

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
matched, cleanup passed and all seven controls were rejected. The main
evidence verifier also checks the five pinned Q045 comparisons. This refresh
grants functional credit for this schedule only. The scoped deviation has a
separate disposition; current critical mappings, measured coverage and S03
acceptance remain open.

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
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report.json \
  --raw-dir .reference/q045-evidence/4ca5ab89-historical
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report-current.json \
  --raw-dir .reference/q045-evidence/current-b044931f-paired
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report-current-0ffdc971.json \
  --raw-dir .reference/q045-evidence/current-0ffdc971-paired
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

The [counter freshness record](../TRANSPORT-COUNTERS.md#evidence-freshness)
describes the earlier forwarding rejection. The standalone Q045 checker
authenticates the submitted reports for their named revisions. Check the
[replay checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
before applying their results to another build.
Separately, all **983 offline tests passed** in a detached snapshot of
`28f672adbb2509879a6e9a3d871919f08fb17f18`, validating the complete pre-counter
evidence within its recorded source scope. That result grants no coverage to
the changed runtime.

## Q045 disposition and remaining review

The independent audit approved deviation `S03-UDP-LINK-LOCAL`; its scope and
reasoning are recorded in the [disposition review](../Q045-DEVIATION-DISPOSITION-REVIEW.md).
The exact cause of the original link-local source variation remains unknown.
Q045 still needs measured structural coverage and slice acceptance review.
This campaign supplies functional candidate evidence, without MC/DC pairs,
exclusions or a coverage percentage.
The [historical report](paired-interface-report.json) and
[`b044931f` report](paired-interface-report-current.json) record the
pinned C# observations, including the run-to-run endpoint variation.
Measured structural coverage and S03 acceptance remain open.

## Client admission at `1773846f`

A third source-pinned campaign at `1773846f0769d4642aa1a82e06cb0e51c7d38d47`
repeated the same topology and schedule after shared encrypted-client admission.
The [submitted record](report-after-client-admission.json) passed all 16 reply
checks, four fresh daemon processes, both completion orders, scoped IPv6
identity, listener policy, exact UDP counter deltas, clean shutdown and rebinding.
All seven mutation controls passed. It used the ordinary Rust 1.99.1 default
feature daemon; the binary digest is retained in the record. Raw observations
and build output remain under `.reference/multi-interface-udp-admission-refresh`.
No runtime or observer change was necessary. The verifier checks all three
records, and the same five unit controls apply to each cohort. These Rust-only
observations supply no MC/DC pairs. The [paired observations and disposition](../Q045-REVIEW-HANDOFF.md)
are recorded separately.

## Paired candidate at `c1ee97d7`

The [paired report](paired-interface-report-current-c1ee97d7.json) compares
two fresh Rust runs with the retained original pair. All 16 client wire
responses matched. Rust preserved the queried address and port for all 16
replies, including eight scoped IPv6 replies. The original used an ephemeral
port for all eight IPv6 replies and a different address for three of them.

The private raw replay and the pinned report check both passed. This rerun
used the same runtime sources as the blocked `0901609b` attempt, in an
environment with network namespaces available. The earlier attempt produced
no observations. Structural coverage and slice acceptance remain open.

## Requalification at `c1ee97d7`

Two [fresh Rust repetitions](paired-interface-report-current-c1ee97d7.json)
preserved all 16 queried endpoints, including eight scoped IPv6 replies.
The DNS replies matched the two retained Technitium runs from `b044931f`.
The [handoff](../Q045-REVIEW-HANDOFF.md) distinguishes those observations
from the four Rust replays. The earlier namespace restriction at `0901609b`
did not affect this run. Structural coverage remains open.
