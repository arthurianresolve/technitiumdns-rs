# Q027 cache publication and retry recovery at `37ae958`

The stock and instrumented Rust 1.99.1 builds at `37ae958160dd81e685c5fbfa251c523d860c9a4f` exercised unscoped native UDP forwarding against isolated synthetic peers. The observers sampled cache state after publication. Stock processes supplied independent client and peer observations.

| Case | Observed state |
|---|---|
| `S05-STALE-002`, NS-only reply during stale eligibility | Both observers retained one stale A entry and its 1,134-byte charge, set an active 10-second retry and left zero failures or flights. The two stock and two instrumented runs returned stale A with EDE 3. The pinned original returned and cached empty NOERROR. [Publication record](resolver-stale-referral-cache-37ae958.json) · [Original comparison](RESOLVER-STALE-REFERRAL.md#pinned-original-observation) |
| `S05-STALE-002`, recovery under both deadline orders | Stock and instrumented runs exercised 20-second and 3-second stale windows with a 10-second retry. Recovery in each trial published one fresh TTL-60 entry, cleared retry and left zero failures and flights. The subsequent warm read used the replacement without reaching the peer. [Deadline record](resolver-stale-referral-recovery-37ae958.json) |
| `S05-FAILURE-001`, SERVFAIL after stale expiry | Both observers removed the expired entry, order key and byte charge. Each published one caller-key failure for the controlled peer with 1,999 ms of the configured two seconds remaining. After expiry, the new A entry replaced the failure and cleared its order index. Two stock and two instrumented runs matched the five typed replies from the original schedule. [Publication record](resolver-expired-stale-cache-37ae958.json) · [Original comparison](FAILURE-CACHE-REVIEW.md#pinned-original-comparison) |

The old offline comparison accepted six mutations that replaced an integer with a numerically equal boolean or float. The corrected verifier rejects these mutations in the expired-entry, stale-referral and recovery records. The regression uses disposable copies. The published captures still pass their wire, source, executable, observer and fixture checks. [Expired-entry controls](../../tools/reference/test_observe_expired_stale_cache.py) · [Stale-referral controls](../../tools/reference/test_observe_stale_referral_cache.py) · [Recovery controls](../../tools/reference/test_recovery_evidence.py)

The results cover the recorded native UDP schedules. The stale-referral deviation, other-route and post-read observations, compiled MC/DC and independent S05/S06 review remain open.

```sh
python3 -B tools/reference/observe_expired_stale_cache.py --capture
bash tools/reference/capture_stale_referral_cache.sh
python3 -B tools/reference/verify_evidence.py
```

The live commands build from clean source in disposable Git worktrees and require user and network namespaces. The stale-referral wrapper checks that its checkout contains the latest remote `dev` before recording a new run. The offline verifier checks the published observations against their recorded revision.
