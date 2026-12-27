# Q027 stale reply TTL and Q040 signature expiry

**Of 108 comparable client replies, 72 matched and 36 differed.** When the
configured stale TTL was zero, Technitium waited for the refresh and Rust
served the old answer at TTL zero. After a failed refresh with TTL 7,
Technitium advertised the retry interval and Rust kept 7. The
[S05-STALE-REPLY-TTL decision](../COMPATIBILITY-ADJUDICATION.md#decisions-for-independent-review)
remains pending. A long advertised TTL can keep an old answer in a downstream
cache after the resolver has recovered.

## Configured replies

The [original capture](original.json.gz) at `38b9818c` used DnsServer
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`. Two independent processes
per accepted setting ran the [Q027 inputs](../resolver-stale-inputs.json).
The zero setting ran four scenarios and each other setting ran eight,
giving 56 trials in eight processes. The [native UDP capture](report.json.gz)
at `d465cf5e` used the [stock and cache observer builds](../cache-default-48af38e9/README.md).
Each ran 18 profiles with resource reporting off, then in reverse order
with reporting on. All 72 processes also answered a local authority control.

| Advertised TTL and reset in seconds | Pinned Technitium | Native Rust |
| --- | --- | --- |
| 0 and 10, refresh held | Direct stale read returned no entry. The client waited for fresh A at TTL 20. | The client received stale A or NODATA with EDE 3, or NXDOMAIN with EDE 19, at TTL 0. |
| 0 and 10, early SERVFAIL | First and next reads returned SERVFAIL with EDE 22 and 13. The failure was cached. | Both reads returned the old A at TTL 0 with EDE 3. |
| 7 and 10, refresh held | Stale reply at TTL 7, then fresh A. | Same client result. |
| 7 and 10 or 15, early SERVFAIL | Both stale reads advertised the reset interval, 10 or 15. | Both advertised 7. Retry followed the configured 10 or 15 seconds. |
| Range controls | Accepted 300. Rejected 301, 86,400 and 86,401 twice each. | Accepted 86,400. Both builds rejected 86,401 with exit 1. This daemon schedule omitted 300 and 301. |

For `S05-STALE-001/002` and `S05-FAILURE-001`, compare prime, first and
next replies at shared settings and a 600 ms wait, normalizing client IDs
and the ephemeral peer port in diagnostic text. Of the 36 differences,
20 occurred at zero (three held first reads and two failure reads per run)
and 16 at 7 (two failure reads for each reset per run). Each comparison
ran four times across the two binaries and reporting modes. Rust sent
upstream DO=1 and Technitium DO=0. The counts concern client replies only.

A separate comparison against the [30-second reference](../resolver-stale-reference.json)
with a 10-second reset found 72 deliberate TTL changes across 216 reads.
The 16 omission controls retained 30 during a held refresh and 10 after
failure. Eight additional recovery sequences supplied 24 more reads.
They bracketed each retry deadline within one second, with no peer work
before it, one refresh after it and a warm replacement. A separate held
profile used a 150 ms wait and a 5-second stale window instead of 600 ms
and 20 seconds. It had no matching original run.

## Cache state and counters

The 156 observer snapshots showed a pending refresh when the old A,
NXDOMAIN or NODATA was selected. Successful publication replaced it with
A at TTL 20. Early SERVFAIL retained the positive entry with retry active.
Every resource-enabled run ended with one positive entry charged 1,125
bytes, no failure entry and no validation reuse entry.

The [offline check](../../../tools/reference/verify_stale_ttl.py) reconciles
all 16 counters before and after each run. Across 240 resolver requests
there were 60 fresh hits, 180 misses including 100 stale responses, 72
foreground starts, 80 refresh starts and 152 peer exchanges. The same 20
failed jobs incremented both worker and refresh failures. Sharing, prefetch
and all admission rejection counters stayed at zero in this schedule.

## Exact signature expiry

The [signed capture](signed.json.gz) at `6a37b0a1` used the
[Q040 fixture build](../denial-corpus-8564f04e/build.json), independent Ed25519 trust
anchors and the real clock. Ten profiles in both orders produced 160
replies and 196 peer exchanges in 20 processes. The selected signature
expired four seconds after signing.

| Seconds after signing | A and AAAA | NSEC and NSEC3 |
| --- | --- | --- |
| 0 | Prime and warm reads returned signed data with TTL 1. | The proof lifetime capped the 60-second records at 4. |
| 2 and 3 | During the outage AD remained set with EDE 3. The TTL was the smaller of the configured value (0, 1, 2 or 86,400) and the remaining 2 or 1 seconds. | Cached NXDOMAIN remained authenticated at TTL 2 then 1 without a stale diagnostic. |
| 4 | The daemon withheld stale data and queried the leaf. | The daemon withheld cached denials and queried the leaf. |
| 5 | Fresh replacement and warm read returned signed addresses at TTL 20. | Fresh A replaced the denial and remained warm. |

At second 4 all profiles returned SERVFAIL with AD clear and EDE 22 and 13.
The immediate repeat reused that failure without peer work. After the
one-second failure interval recovery fetched the leaf and its DNSKEY.
[Fresh denials at equality](../denial-corpus-8564f04e/README.md) can still
authenticate at TTL zero. This extends the existing
`S05-VALIDATION-002/R8198-LIFETIME/exact-expiration` case. Coverage stays
at 71 of 97 IDs. The signed fixture used Rust alone without a co-hosted
authority. The matching signed Technitium comparison, broader integration
and independent review remain open. RFC 8198 synthesis remains disabled.

## Reproduction and exclusions

Run offline at the repository root with the producer commits available.

```sh
python3 -B tools/reference/verify_stale_ttl.py
python3 -B tools/reference/verify_signed_stale_ttl.py
PYTHONPATH=tools/reference python3 -B -m unittest test_stale_ttl test_signed_stale_ttl test_s05_followups test_archive_qualification
```

For fresh captures use the corresponding producer revisions above, fresh
private output directories and isolated loopback. Supply the two ordinary
executables, the fixture daemon and a Python environment with dnspython
2.9.2 and cryptography 51.0.1. The original driver needs the pinned
DnsServer and TechnitiumLibrary builds, dotnet, cli and packages under
`$PRIVATE`. Keep raw outputs, logs and keys outside Git.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_stale_ttl.py --stock "$STOCK" --observer "$OBSERVER" --output "$OUT/paired"
python3 -B tools/reference/capture_original_stale_ttl.py --private "$PRIVATE" --output "$OUT/original"
unshare -Urn "$PY" -B tools/reference/capture_signed_stale_ttl.py --binary "$FIXTURE/tdnsd" --output "$OUT/signed"
```

Excluded Rust pilots stopped on a tuple/list mismatch and an incorrect
upstream DO expectation. The first original run stopped before refresh
because the driver required an expired entry. An isolated pilot confirmed
the zero-TTL miss. The [disposable driver](../../../tools/reference/capture_original_stale_ttl.py)
now requires that miss only at zero and records the range exception as
exit 64. The original assemblies were unchanged. In TechnitiumLibrary,
`TechnitiumLibrary.Net/Dns/DnsCache.cs` lines 1170–1178 enforce the
300-second maximum and `Dns/ResourceRecords/DnsResourceRecord.cs` lines
522–526 and 681–695 govern zero-TTL eligibility. The runner built with
.NET SDK 10.0.405 and runtime 10.0.16, with 11 existing ECS warnings and
zero errors. The signed capture emitted an unused DSA import deprecation
warning. Only complete repeats contributed to the archived reports.
