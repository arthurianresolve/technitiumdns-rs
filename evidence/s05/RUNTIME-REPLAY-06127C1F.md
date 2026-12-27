# ECS, stale answers and DNSSEC replay on the corrected runtime

The runtime at `06127c1f` also supplied the [forwarding comparison](integrated-forwarder-06127c1f/README.md).
The [stale-referral observer](resolver-stale-referral-cache-1296462.json)
used `1296462f`, which has the same crate, vendor, toolchain, manifest,
lockfile and runtime-checker inputs. The earlier reports retain their
producer identities and digest checks. All observations used synthetic
fixtures and isolated peers.

## Cache behavior

- [S05-ECS-001 zero cap](resolver-ecs-cap-zero-native-06127c1-pair.json)
  reproduced the cold and warm outcomes in two runs. An explicit client
  /24 produced source /0 upstream and client scope /0. Warm reads needed
  no second peer exchange.
- [Unsolicited ECS](resolver-iterative-unsolicited-ecs-native-06127c1-pair.json)
  covered validation off and on, ten distinct processes and six rejection
  controls. The original comparison and the Rust refusal remain separate.
- [S05-STALE-002 recovery](resolver-stale-referral-recovery-1296462.json)
  repeated both deadline orders. In two observed daemons, stale reads
  retained the published generation and active retry with zero flights.
  Replacement cleared the retry. This covers the default native UDP route.
- The [pre-fix daemon](resolver-iterative-nxdomain-before-eca6ffa-peer-06127c1.json)
  at `eca6ffae` returned SERVFAIL in both validation modes. The terminal
  lookup for the absent name was NS. With validation enabled, DS and
  DNSKEY requests followed. The same peer binary served [run A](resolver-iterative-nxdomain-06127c1-a.json)
  and [run B](resolver-iterative-nxdomain-06127c1-b.json) on the corrected
  runtime. The two runs covered 36 scenarios each and 360 replies in total.
  Nine mutations were rejected.

## DNSSEC interoperability

The [42 algorithm workloads](pq-dnssec-algorithms-06127c1.json) and
[55 advertised-policy cases](pq-dnssec-policy-06127c1.json) each ran twice.
Both case sets matched their previous typed outcomes.

| Comparison | Verified observations |
|---|---|
| [BIND IPv6](pq-dnssec-bind-ipv6-06127c1.json) and [iterative parent DS](pq-dnssec-bind-iterative-06127c1.json) | 64 encrypted and 14 iterative trials. The complete iterative trace matched the earlier trace before compaction. |
| [MTL forks](pq-dnssec-mtl-forks-06127c1.json) | 12 trials, 60 direct and 24 downstream replies |
| [ZSK rollover](pq-dnssec-mtl-rollover-06127c1.json) and [KSK transition](pq-dnssec-mtl-ksk-06127c1.json) | Two five-phase ZSK runs and 144 replies in four KSK trials |
| [PowerDNS authority](pq-dnssec-powerdns-authority-06127c1.json) and [recursor](pq-dnssec-powerdns-recursor-06127c1.json) | 18 authority trials and 444 replies across ten paired recursor scenarios |
| [Cross-zone A](pq-dnssec-cross-zone-06127c1-a.json) and [B](pq-dnssec-cross-zone-06127c1-b.json) | 120 typed replies and repeated peer observations |

Run `python3 -B tools/reference/verify_evidence.py` from the repository root.
Independent compatibility decisions, representative load, Q040 denial
review and integrated acceptance remain open.
