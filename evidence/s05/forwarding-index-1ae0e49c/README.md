# Forwarding index comparison

The [report](report.json) binds the index, previous linear scan and observer
to `1ae0e49c`. The two-worker collector verified all 14 original processes,
769 physical rows and 480 selector rows before starting the ten candidate
runs. An earlier direct invocation lacked the collection manifest. Its
candidate outputs were set aside before replaying all ten through the gate.

The raw audit and offline verifier passed at the recorded revision.
The [forwarding reload changes](../forwarding-index-current/README.md#forwarding-reload-lifecycle-update)
require a new integrated comparison. The [separate reload trials](../forwarding-reload-cd22bae4/README.md)
cover UDP traffic and a DoT-to-UDP transition. Matched load, DoH/2 and
DoQ reload, validating routes and independent review remain open.
