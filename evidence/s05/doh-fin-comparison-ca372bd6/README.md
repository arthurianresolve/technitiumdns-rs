# Explicit HTTPS FIN requalification at `ca372bd6`

Eight fresh Rust processes recheck the explicit default and reusable paths
with the native FIN peer's new optional DO-bit observation. The explicit peer
still requires DO clear. Four unchanged frozen original processes are reused.
The [comparison](comparison.json) checks 72 replies and reports zero diagnostic
differences. [Execution](execution.json) preserves the original manifest,
producer and artifact identities; [qualification](qualification.json) reuses
Rust verification on identical runtime inputs.

The [new native default comparison](../native-doh-fin-ca372bd6/README.md)
retains its four newly captured original processes separately. Its upstream
DO, replay and authority findings are not hidden by this explicit result.

```sh
python3 -B tools/reference/compare_doh_fin.py --archived evidence/s05/doh-fin-comparison-ca372bd6
```

These captures describe their named producer; later runtime changes require
requalification. Independent review, other original lifecycle counterparts,
load, MC/DC and slice acceptance remain open. Raw logs and artifacts stay out
of Git.
