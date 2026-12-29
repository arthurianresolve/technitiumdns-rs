# Q046 unsigned-schedule source-scope replay at `7f64fe9e`

This replay validates the Q046 current-source projection after adding the
unsigned daemon profile. The projection is selected only when the default
build recipe, normalized observer and captured route-source hashes match the
reviewed `dab34453` capture. It omits the bodies of one offline authority
command, six DNSSEC validator methods and eight top-level proof helpers. It
keeps their headers and owners, and fails closed for missing, duplicate or
misplaced functions, body attributes and declarations, and unknown or
qualified macros. Other observer or build profiles keep all 15 bodies in
scope.

At candidate `7f64fe9ea9c743bb520e600302d27940f790458f`, the complete Q046
source-policy suite passed all 28 tests. The retained current pair replayed
with 13 mapped fields, 25 candidate-only field mappings, two captures, 63
rejected candidate controls and 14 rejected original controls. The exact
outputs are in [`test.stdout`](test.stdout) and [`verify.stdout`](verify.stdout).

The checks establish freshness and internal replay of this retained unsigned
Q046 resource comparison. They do not add a capture or close the open
independent review, broader owner accounting, signed-validation comparison,
or S01 acceptance obligations.
