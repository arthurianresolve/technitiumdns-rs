# UDP response budgets at `c1ee97d7`

The [comparison](comparison.json) and [socket summary](socket-summary.json)
cover 109 synthetic cases. The original and Rust implementations returned
80 identical UDP responses. The other responses showed 27 EDE differences
and two glue differences without OPT. These differences remain visible.

The [bounded fuzz runs](fuzz-runs.json) used 109 seeds and five regression
cases. Rust 1.99.1 completed 10,000 executions and the separate nightly
AddressSanitizer build completed 100,000. Both binaries and logs passed the
private artifact checks. Run `python3 -B tools/reference/verify_udp_fuzz_run.py`
from the repository root to verify the published reports and input bindings.
The bounded runs supply no coverage percentage or release qualification.
