# MI-006 replay at `7212323b`

Two pinned original processes and the Rust candidate exercised 109 cases
over loopback UDP and TCP. The [comparison](comparison.json) and
[socket summary](socket-summary.json) retain 80 identical UDP results,
27 EDE differences and two glue differences without OPT. All TCP results
matched the fixture. All six signed DNSKEY and A budgets matched over both
transports. The existing dispositions remain open.

The [fuzz record](fuzz-runs.json) includes the same 109 seeds plus three
retained regressions and two signed DNSSEC seeds. Rust 1.99.1 completed
10,000 executions and the separate nightly AddressSanitizer build completed
100,000. Both logs and binaries passed digest and completion checks.
Run `python3 -B tools/reference/verify_udp_fuzz_run.py` from the repository root
to check the published inputs and both reports. This bounded run grants no
release or coverage credit.
