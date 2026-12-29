# Native follow-up publications at `13737268`

The [complete refresh at `c2d4fbab`](../s05/native-source-c2d4fbab/README.md)
now passes all 19 native schedules and both signed comparisons under the
reconciled contracts. This record preserves the earlier failures and scope.

The [hosted capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52469093452/job/162316156536)
ran on `1373726884cc9411a29a8889e3e245e773c1b2c4`, whose runtime includes
the configured-forwarder response reserve. Its green workflow conclusion
was incorrect: the initial log pipeline masked two failed commands. The
workflow now uses explicit Bash with `pipefail`, and the producer retains
failed signed-comparison inputs for diagnosis. Actionlint, shell syntax and
a failed-producer pipeline control passed after that correction.

Eighteen of nineteen native schedules completed both isolated passes and
the existing comparators. Local execution repeated all eighteen offline
comparisons against current source and the frozen original fixtures. The
signed unsolicited-ECS pair also passed local source and comparison checks.
Only their 46 normalized candidate publications were installed. Earlier
versions remain in Git history; original expectations were not changed.

The passing native schedules cover malformed negative admission, positive
EDE, broad stale fallback, private ECS, benchmark sources and isolation,
stale CNAME scope, CNAME negative responses, incomplete TC, late UDP,
unscoped and scoped zero-TTL stale responses, waiter caps, stale referrals,
timeout fallback, atomic views, IPv6 ECS caps and bounded multiple EDE.
Each retained report carries its stable case ID, source manifest, executable
and process identities. These are comparison results, not new performance,
coverage or independent-review credit.

Two failures remain explicit:

- `ecs_zero_boundaries` rejected the captured zero-cap pre-readiness result.
  Its legacy comparator requires rejection before readiness, whereas the
  separate current route campaign exercises supported zero caps. The
  failing raw observation was not retained by the original workflow. The
  corrected artifact selection retains that comparison on the next run;
  reconcile the exact observation and intended profile before changing
  assertions or regenerating this report. A [local repeat at `5e86237f`](ZERO-CAP-READINESS-5E86237F.md)
  now records both readiness events and the harness's five-second kill,
  confirming the obsolete rejection assumption.
- The signed-negative comparator rejected the peer row shape/count. It
  published no replacement negative report. The corrected producer keeps
  both raw synthetic runs and provenance under the retained artifact tree
  so the next run can distinguish observer schema, query count and runtime
  behavior. Original expectations and peer-count assertions remain intact.
  The [corrected diagnostic capture](SIGNED-NEGATIVE-PEER-WORK-5E86237F.md)
  now isolates one fewer DNSKEY exchange in each scenario in both repeats;
  the peer-row fields match and the count assertion remains unqualified.

Artifact `18121739293` matches GitHub's archive digest
`148737578452eb9f9e0a3351454b03ea28e064b11fe3fae18bba50d2642b043e`.
All 46 decoded gzip publications match the per-file SHA-256 printed by the
producer. Each destination was checked against Git's tracked candidate
paths before installation. Logs, binaries and raw observations stay outside
Git. No campaign baseline or S05/S06 acceptance advances from this partial
run. A corrected capture with explicit failure propagation remains required.
