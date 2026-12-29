# Native routes after process descriptor reporting

At `2cb17e64`, two fresh passes repeated the
[route schedules and original comparisons](../native-route-pairs-7212323b/README.md).
For S05-ECS-001, the Rust daemon echoed /24 cold and warm under the
zero cap. The original returned source zero cold and /24 warm. In both
validation modes unsolicited ECS produced SERVFAIL with no additional
peer work for the second client. S05-NEG-MINIMIZED-001 covered 36
scenarios in five phases twice. All 360 replies and peer counts passed.

Run `python3 -B tools/reference/verify_native_route_pairs.py` to validate
the six reports, their build and process identities and the archived pairs.
Q043 disclosure and cache selection review remain open.
