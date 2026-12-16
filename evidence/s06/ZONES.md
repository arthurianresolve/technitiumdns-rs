# S06 zone publication and delegation review

**16 December 2026. Q034 and Q035 resolved at revision 2 for the scopes below.**
Codex reviewed the source, captures, comparison controls and Rust tests. A
second Codex review independently decoded the DNS exchanges with dnspython
2.9.2 and reconciled both runs. The reference observations agreed. The [subsequent review](LIMITS.md) covers Q036 and Q037. The [S06 review](EXIT.md) records the final integration checks. These functional
results give no MC/DC credit.

[Revision tested](https://github.com/arthurianresolve/technitiumdns-rs/commit/9a488e171dd364370c52fa06334120720b1dda5c)
on x86_64-unknown-linux-gnu with Rust 1.99.1, default features and Cargo.lock
SHA-256 `277e49678c21755e601d0ecd4d84a25e906fd92ded8a360672cf71b8a148fe5b`.
[Reviewed observations](zone-reference.json) include the harness and assembly
digests, original operations and responses. See the [operator notes](AUTHORITY.md#catalogue-upgrade-check)
before loading a previously accepted manifest.

## Q034 publication and ownership

**A rejected candidate left the prior committed records and owner intact.**
A rename awaiting directory sync has a separate recovery rule. The
[store tests](../../crates/tdns-authority/src/store/tests/publication.rs)
paused the actual writer while a concurrent reader obtained an immutable
snapshot. SOA and alias lookups used that same snapshot. The test read the
committed bytes separately and checked them again after reopening the store.

| S06-PUBLISH-001 observation | Live answer | File and recovery |
|---|---|---|
| A serving during validation of B | Serial 100, alias to host, 192.0.2.2 | A |
| B rejected, timed out or cancelled before rename | A | A after each reopen |
| B renamed, before directory sync completes | A | Complete B visible in the directory |
| Directory sync succeeds | New readers get serial 101, alias to changed, 192.0.2.12. An earlier pinned reader still gets A | B after reopen |
| Directory sync fails after rename | A while the sync remains pending | The surviving file was B on this filesystem. Reopen synced B before serving it |
| Sync retry succeeds, then C fails validation | B | B remains committed. Exact B replay keeps the same snapshot |

The test injected validation, timeout, interruption and directory sync outcomes
at controlled boundaries. [Daemon checks](../../crates/tdnsd/src/authority.rs)
also exercised the deadline and shutdown channel. Physical power loss and
outgoing transfer concurrency were outside this test. The original
[publication probe](../../tools/reference/ZoneLifecycle/Publication.cs)
measured settled states after each operation. It observed A after rejection
of an apex CNAME and duplicate zone load, then B after a full import and
reload. Each server instance read its own saved zone files on restart.
The original supplied no evidence of transactional writes under interruption.
The Rust timing and durability assertions are project requirements.

**S06-PUBLISH-002 preserves independent ownership during a conflicting
refresh.** The [live daemon test](../../crates/tdnsd/tests/authority/publication.rs)
observed UDP and TCP alias and SOA replies after each acknowledgement, with
no concurrent writer. The complete committed manifest supplied the ownership
field. An upstream control succeeded before the local checks.

| Rust generation | Observation |
|---|---|
| 1 | Independent lab.example.com. at serial 100 |
| 2 | Added other.example.com. under catalog.example.com. at serial 200, address 192.0.2.3 |
| 2 retained | Duplicate origin with a simultaneous neighbour edit rejected. State-only restart restored both zones. Changing only the independent zone's owner also failed |
| 3 | Neighbour refreshed to serial 201 and 192.0.2.4. Independent serial, alias, address and ownership survived refresh and restart |
| 4 | Neighbour omitted, independent primary retained through exact replay and state-only restart |

The [original membership API](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L1848-L1951)
allows an explicit administrative enrolment in a real catalogue. It adds
a member PTR, rejects repeat enrolment and detaches the member on removal
while preserving its primary records. The Rust manifest has no equivalent
enrolment operation. A direct owner replacement is rejected. Compare
generation 3 with the original **after detachment**. Generation 4 separately
tests omission from the complete Rust manifest. Revisit explicit enrolment
in S09 and secondary membership in S13.

The [previous revision](https://github.com/arthurianresolve/technitiumdns-rs/commit/b1cbff3cb81375f7c1f7b55e518d353d92cc1359)
accepted a primary naming itself as its catalogue. The pinned original
rejected self-membership and an ordinary primary used as a catalogue.
[Validation](../../crates/tdns-authority/tests/zone.rs) now checks all origins
independently of case and input order, including forwarders. The same
baseline also reported only the injected filesystem error after rename.
The corrected diagnostic identifies the renamed generation and the reload
message reports the active generation. The original [zone load path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L436)
and catalogue calls were exercised with synthetic data only.

## Q035 legacy delegation

**Only NS established a cut in these unsigned cases.** The
[original probe](../../tools/reference/ZoneLifecycle/Delegation.cs) queried
the child NS, the nameserver A, child DS and types 61440, 54 and 65003.
All requests were IN, RD clear, without EDNS or signalling. Each phase ran
before and after native zone save and reload. The
[Rust test](../../crates/tdnsd/tests/authority/delegation.rs) repeated each
phase live, in a fresh store imported from the complete export, and on
state-only restart. A separate SOA query checked the live serial even when
referrals were identical.

| Phase | Records at the child | Result |
|---|---|---|
| 0, 1 | NS with glue, then NS with both opaque types | Same referral and glue. DS returned authoritative NODATA with the current parent SOA |
| 2, 3 | NS and DS, then NS and DS with both opaque types | Same referral and glue. DS returned the parent record |
| 4 | DELEG only | Exact opaque answer. No referral |
| 5 | DELEGPARAM only | Exact opaque answer. No referral |
| 6 | DELEG, DELEGPARAM and unrelated TYPE65003 | Each exact query returned its own data. No referral |

S06-DELEG-001 checked owner, type number, class, TTL and all RDATA bytes.
The opaque samples were `ff780003c00c00` at TTL 71, `00ab00` at TTL 72 and
`c00c33` at TTL 73 respectively. S06-DELEG-002 checked the client-visible
cut, flags, answer, authority and additional sections. Compare the pinned
[unknown data codec](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsUnknownRecordData.cs#L55-L81)
and [referral construction](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L3900-L3955).

On 16 December 2026 the [IANA registry](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)
listed temporary assignments DELEG 61440 and DELEGPARAM 54 through
16 October 2027. The behaviour reference is [draft-ietf-deleg-13](https://datatracker.ietf.org/doc/html/draft-ietf-deleg-13).
Use the registry for the numbers. The [Knot 3.6.3 change](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L1-L15)
motivated this check. Interpretation, indirection and experimental signalling
remain disabled. Recheck on registry, draft or codec changes. S07 owns the
transfer rerun and S10 owns signing and denial proofs.

## Reproduction and limits

The [capture runner](../../tools/reference/capture_authority.sh) checks the
[S00 source pins](../s00/review-2026-12-15/reproduction.json) and uses SDK
10.0.405, runtime 10.0.16 and the locked development harness. Two original
processes in separate loopback-only namespaces each produced 19 publication
observations with 62 UDP checks and 84 delegation replies. Each fresh
server instance loaded the saved files in its case directory. Here the
private namespace used the same loopback setup variant as [Q011](REPLAY.md#reproduce).
The three altered assembly digests, parent namespace and occupied directory
were each rejected before case output.

Only an optional reference refresh needs .NET. Run these commands in a
disposable development checkout and review the new file in the printed
directory without changing the frozen expectations.

```sh
bash tools/reference/bootstrap.sh
bash tools/reference/capture_authority.sh zones
```

The two private capture SHA-256 values were
`6f945afdfacd6af2b6d37bd11e45e199d29020699a2d6ec10138cb392edf276f`
and `ac60e2c4a064179d262ea85408a5cb062cd63d11050e5b5492aae0e70d8690df`.
The [comparator](../../tools/reference/compare_zones.py) checked each pair
of initial and reloaded replies before keeping one normalized phase. The
reviewed SHA-256 is `6c68daf8e21bc9fdb2027ccf59f568ceefe31ef5427130deee4c4b10a1741a4c`.

Run the candidate checks on isolated Linux loopback with cached dependencies.

```sh
python3 -B tools/reference/verify_evidence.py
bash tools/reference/replay_zones.sh
```

Each of two Rust passes matched 13 store observations, 10 daemon snapshots
and 126 UDP replies. The Rust test separately checked 126 equivalent TCP
replies. Six [negative controls](../../tools/reference/test_compare_zones.py)
rejected a mixed snapshot, changed owner, missing restart, opaque byte change,
a DELEG answer substituted for a referral, and missing glue. Reopen the
affected questions if the test inputs, implementation, source pins or
observation method change.
