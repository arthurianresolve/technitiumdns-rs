# S01 administration lifecycle follow-up

On 22 December 2026, the current Rust 1.99.1 daemon from runtime source
`256c287def0f711d7319410c91d32c4d10780a75` passed a process-level
administration test on Linux x86_64. The binary SHA-256 was
`4b9603b85d5a4cd26e54077a3687cf39ae2cd793519778e63bb2a7a056d2ccb4`.
The production lockfile SHA-256 was
`ecc339ea8700bea9f88e29f8b2ad45a7f35cec6f47c32d98560df7aa925a0f52`.

The [test driver](../../tools/lifecycle/check_admin_deadlines.py) opened an
incomplete request and observed closure after 3.002 seconds. In a separate
fresh process it filled all 32 administration slots, held an additional
complete request in the queue, then sent SIGTERM. The daemon stopped in
0.264 seconds. The queued request received no response and the admitted
connections closed. Both processes used isolated loopback ports.

The Verify workflow now runs this check after the locked workspace build and
tests. The driver has SHA-256
`e386bda791e8cd2df0e11b8169bbf4899ea9e0c9bac9f1ca0e9b5b2617c46dac`.
It checks the existing three-second connection deadline, 250 ms drain window
and two-second total shutdown bound without changing the Rust runtime source.

The DNSCrypt-enabled daemon repeated the process check from a separate binary
with SHA-256 `386d502b535af0c1958de49ceb8ce2c1e8457660c1cea845e46ca9ec5e37cc05`.
It observed a 3.001 second deadline and a 0.267 second drain with the queued
request suppressed. CI repeats this check after the DNSCrypt feature build.

This supplements the [historical S01 acceptance](REVIEW.md). The observed
timings apply to this host and load. Cross-host package reproduction and full
critical decision measurement still need their own evidence.
