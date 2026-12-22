# Current-source algorithm and policy replay at `a2292be`

Two isolated runs at `a2292be84a20d0d7495fc2b2f0718c7874e313e5` passed the
S05 algorithm and advertised-PQ policy suites on Rust 1.99.1. The source-bound
[algorithm record](pq-dnssec-algorithms-a2292be.json) contains 42 workloads
covering algorithms 14–19; the [policy record](pq-dnssec-policy-a2292be.json)
contains 55 scenarios across forwarding, conditional forwarding, iteration,
DoT and conditional DoT. Export requires byte-identical typed summaries,
independent test-process identities and isolated loopback namespaces. Both
records bind the runtime tree, peer source tree, lockfile and executable
digests to the candidate commit.

The paired runs used test process IDs 885802 and 886176. Both used daemon
SHA-256
`4760126c07887246d514b34eac069875d9b05b1ff8903f19cb5d8e0208096b52`, test
binary SHA-256
`deccc64cfc26f3442215d14d5f648283a211a2729b9d3e3eb1e4626853d85f43`, and
peer binary SHA-256
`72dd45229e7d4cf6e340cabcbad1cb9d1ea9c4bb6905f4829946cc180c695f3f`.
The source-bound record verifier passed for both suites, and the complete
repository evidence verifier now checks these records as the current Q044
algorithm and policy replay.

This refresh establishes repeatable current-candidate outcomes. It does not
close Q044: pinned-Technitium policy observations, independent review, MC/DC,
remaining mixed-zone policy and rollover transitions, and integrated S05
acceptance remain open.
