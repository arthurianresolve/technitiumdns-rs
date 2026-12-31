# Default-feature cache and UDP requalification at `72b2ad10`

Thirteen frozen cache schedules completed twice per executable on the
`72b2ad10` runtime. The paired stock and cache-observer runs covered 72 fresh
daemon processes and 108 observer snapshots. Four additional UDP source-port
reuse captures covered eight more daemons. Both the delayed complete reply and
the malformed three-byte and one-byte replies left the current lookup pending;
all clients received the current answer and warm reads caused no additional
peer work or failure-cache entries.

The [build record](build.json) binds a default-feature release stock daemon to
a separately built default-feature development observer. Both builds compiled
all repository and vendored targets from isolated Cargo targets. The observer
uses the recorded cache instrumentation overlay. The compressed schedules and
four literal UDP reuse reports contain only synthetic, normalized evidence.
Raw packet data and process logs remain in ignored `.reference/` storage.

Reproduce the schedule set with the recorded binaries and checkout:

```sh
python3 -B tools/reference/capture_s05_cache_evidence.py \
  --stock .reference/cache-default-72b2ad10/stock/tdnsd \
  --observer .reference/cache-default-72b2ad10/observer/tdnsd \
  --observer-source .reference/cache-default-72b2ad10/observer-checkout \
  --output .reference/cache-default-72b2ad10/capture
```

The [offline verifier](../../../tools/reference/verify_s05_gap_evidence.py)
checks the report identities, source and binary bindings, cache snapshots,
process uniqueness, UDP reuse outcomes and rejection controls. Independent
compatibility review, the broader Q027 scope, structural coverage and slice
acceptance remain separate work.
