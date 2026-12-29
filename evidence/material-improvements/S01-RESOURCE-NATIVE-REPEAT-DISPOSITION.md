# S01-RESOURCE-NATIVE-REPEAT disposition

## Decision

Supersede the proposed compatibility exception for extra native resolver work
after the shared flight is released. The reviewed schedules do not establish
an intentional post-release extra-work difference. This disposition applies
only to that exception; it does not close Q046 or S01.

## Evidence

The two retained original observations in
[`original-resource-reporting/observations.json`](original-resource-reporting/observations.json)
record `client_timeout_ms=10000`, all TCP callers disconnected, and
`extra_peer_queries_after_release=0` in both iterative trials. The paired
candidate reports at [`candidate-resource-report-a.json`](candidate-resource-report-a.json)
and [`candidate-resource-report-b.json`](candidate-resource-report-b.json)
were produced from source commit `7581a177` and source-checked at `fc9ce270`.
They use a 10,000 ms native client and listener timeout, hold the terminal
flight for 3,200 ms, and record zero post-release peer queries in both
captures.

The candidate fixture performs five bootstrap queries and has its own warm
read. Those request counts and warm behavior are candidate-only and are not
used to claim total-work, warm-read or shared-worker-lifetime parity. The
original production listener default and exact timeout expiry remain
unmeasured.

## Independent review

Reviewer: GPT-6.1-Sol Codex subagent, read-only deviation disposition audit,
2026-12-29, against clean `dev` commit `fc9ce270fcbbc08369fc648ee1bd9d7c3503fe13`.
The reviewer confirmed the original zero-post-release observations, checked
the current schema-4 candidate captures, and recommended superseding only the
extra-work exception. The review does not approve any broader Q046 claim.

## Retest triggers and remaining scope

Reopen this disposition if the caller-disconnect/rejoin behavior, retry
schedule, bootstrap fixture, release boundary or observation window changes.
Native TCP fallback cancellation, unmeasured transport ownership, internal
cache residency, matched-load performance and compiled MC/DC occurrence
mapping remain open under Q046.
