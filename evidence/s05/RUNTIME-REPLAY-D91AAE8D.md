# S05 resolver replay after the DNSSEC lifetime correction

The [verifier](../../tools/reference/verify_evidence.py) checks the runtime
inputs of each new report against the candidate. The [forwarder](integrated-forwarder-d91aae8d/build.json)
at `d91aae8d` and the stale-referral build at `c1940c71` share those inputs.
The [earlier replay](RUNTIME-REPLAY-608C18B5.md) remains pinned to its own
builds. These comparisons do not grant compatibility approval.

## ECS, referrals and minimized names

| Case | Observation |
| --- | --- |
| S05-NEG-MINIMIZED-001 | The [pre-fix daemon](resolver-iterative-nxdomain-before-eca6ffa-peer-d91aae8.json) returned SERVFAIL after four upstream queries with validation off and eleven with it on. Both ended on NS. With the same peer binary, [run A](resolver-iterative-nxdomain-d91aae8-a.json) and [run B](resolver-iterative-nxdomain-d91aae8-b.json) passed 36 scenarios each, covering 360 replies and nine rejection controls. |
| S05-ECS-001 | The [zero-cap pair](resolver-ecs-cap-zero-native-d91aae8-pair.json) sent source /0 upstream for client /24 and needed no warm peer query. The [unsolicited ECS pair](resolver-iterative-unsolicited-ecs-native-d91aae8-pair.json) covered both validation settings, ten distinct processes and six rejection controls. |
| S05-STALE-002 | After an incomplete referral the [observer](resolver-stale-referral-cache-c1940c7.json) retained the published generation and active retry with no outstanding lookup on either stale read. [Fresh replacement](resolver-stale-referral-recovery-c1940c7.json) cleared retry in both deadline orders. |

The [negative-response checker](../../tools/reference/check_iterative_nxdomain.py)
previously accepted four malformed record-type lists and a decreasing
cumulative peer count at the checking-disabled transition. The [regression](../../tools/reference/test_iterative_nxdomain.py)
reproduced all five errors before the fix and rejected all five afterwards.
The first stale-referral attempt stopped before a trial because the sparse
checkout omitted two reference inputs. Both were restored from Git before
the two stock and two observer runs.

## DNSSEC interoperability

For S05-PQ-DNSSEC-001/002, the [42 algorithm workloads](pq-dnssec-algorithms-d91aae8.json)
and [55 advertised-policy cases](pq-dnssec-policy-d91aae8.json) each ran
twice. The typed results matched the earlier replay.

| Comparison | Verified observations |
| --- | --- |
| [BIND IPv6](pq-dnssec-bind-ipv6-d91aae8.json) and [iterative parent DS](pq-dnssec-bind-iterative-d91aae8.json) | 64 encrypted and 14 iterative trials. The complete iterative trace matched the retained fixture and observations before compaction. |
| [MTL forks](pq-dnssec-mtl-forks-d91aae8.json) | 60 direct and 24 downstream replies. |
| [ZSK rollover](pq-dnssec-mtl-rollover-d91aae8.json) and [KSK transition](pq-dnssec-mtl-ksk-d91aae8.json) | Two five-phase ZSK runs and 144 replies in four KSK trials. |
| [PowerDNS authority](pq-dnssec-powerdns-authority-d91aae8.json) and [recursor](pq-dnssec-powerdns-recursor-d91aae8.json) | 18 authority trials and 444 replies across ten paired recursor scenarios. |
| [Cross-zone A](pq-dnssec-cross-zone-d91aae8-a.json) and [B](pq-dnssec-cross-zone-d91aae8-b.json) | 120 typed replies and matching peer work across the pair. |

The first BIND iterative run used a test-linked executable. The published
repeat used the same fixture-root daemon as the IPv6 run and reproduced
the initial observations. PowerDNS control sockets originally exceeded
the Unix path limit in long working directories. A [regression](../../tools/reference/test_powerdns_recursor.py)
covers the fix. The short-path pair above and a separate long-path pair
each matched internally. Between pairs, Recursor startup differed in
root NS and DNSKEY requests at the first cold query. Typed replies agreed.

## Cache checks

The [default-feature capture](cache-default-d91aae8d/README.md) and
[signed capture](cache-signed-d91aae8d/README.md) use distinct binaries.
Each records both stock behavior and direct cache observations. Both
retain the original comparison criteria.

## Cache and signed route comparisons

Six schedules used the same stock and observer fixture-root binaries at
`d91aae8d`. The 760 new Rust processes reproduced the field differences
against the pinned Technitium controls. Each reply count compares the
stock daemon with Technitium once. Observer runs check cache state separately.

| Workload | Rust processes | Paired replies | Evidence |
| --- | ---: | ---: | --- |
| Zero-cap coexistence | 128 | 704 | [Reports](native-zero-coexistence/rust-d91aae8d.json.gz) · [Comparison](native-zero-coexistence/comparison.json) |
| Signed UDP denial | 32 | 96 | [Reports](signed-zero-denial/rust-d91aae8d.json.gz) · [Comparison](signed-zero-denial/comparison.json) |
| Encrypted denial over IPv4 | 192 | 576 | [Reports](encrypted-zero-denial/rust-d91aae8d.json.gz) · [Comparison](encrypted-zero-denial/comparison.json) |
| Encrypted denial over IPv6 | 192 | 576 | [Reports](ipv6-encrypted-zero-denial/rust-d91aae8d.json.gz) · [Comparison](ipv6-encrypted-zero-denial/comparison.json) |
| CD and checked queries | 192 | 576 | [Reports](checked-ecs-routes/rust-d91aae8d.json.gz) · [Comparison](checked-ecs-routes/comparison.json) |
| Positive DNSSEC chains | 24 | 36 | [Reports](pinned-pq-positive/rust-d91aae8d.json.gz) · [Comparison](pinned-pq-positive/comparison.json) |

The first IPv4 encrypted denial capture stopped on timeouts and unexpected
diagnostics during concurrent builds. The cause remains unconfirmed. Both
encrypted schedules completed with the original deadlines and comparison
rules. The [offline reader](../../tools/reference/paired_rust_reports.py)
checks the compressed digests for both generations before decoding the new
reports. The original controls remain unchanged.

The [signed-route comparison](do-signature/README.md) used the daemon and
peer from the [policy replay](pq-dnssec-policy-d91aae8.json). Two native
runs ([A](do-signature/native-d91aae8d-a.json), [B](do-signature/native-d91aae8d-b.json))
and two negative runs ([A](do-signature/negative-d91aae8d-a.json), [B](do-signature/negative-d91aae8d-b.json))
covered 48 Rust processes. The initial runs used a different fixture-root
binary and were excluded. The replacement pair reproduced their typed
observations. The [multi-EDE replay](multi-ede-cache-d91aae8d.json)
recorded a 41,136-byte SERVFAIL in each of four processes.

The [VM108 pressure replay](../s15/vm108-cache-d91aae8d/README.md) used
ordinary release binaries. All 557,056 replies passed. The candidate avoided
512 hot refetches while using more CPU and reaching a higher observed
memory high-water mark in both runs. Median cycle p99 ranges overlapped.
