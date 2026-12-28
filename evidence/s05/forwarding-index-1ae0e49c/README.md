# Forwarding index comparison

The [report](report.json) binds the index, previous linear scan and observer
to `1ae0e49c`. The two-worker collector verified all 14 original processes,
769 physical rows and 480 selector rows before starting the ten candidate
runs. An earlier direct invocation lacked the collection manifest. Its
candidate outputs were set aside before replaying all ten through the gate.

The raw audit and `python3 -B tools/reference/verify_forwarding_index.py` pass.
This establishes startup selection for the tested routes. The
[reload gap](../forwarding-index-current/README.md#forwarding-reload-lifecycle-gap),
matched load, encrypted and validating routes and independent review remain open.
