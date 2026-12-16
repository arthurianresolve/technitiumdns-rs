# S04 recursive CNAME policy

This fixture prepares the CNAME portion of `S08-ORIGIN-002` (Q028). It uses
the original recursive CNAME check and default forwarder with a synthetic
three-name chain. The runner verifies the loaded Core and TechnitiumLibrary.Net
assemblies against the S00 build and starts a fresh server and a loopback UDP
peer for every case. The peer sends the full chain and answers each suffix
query. Each process runs in a separate network namespace with only loopback.
No feed request leaves the namespace. The original Core reads the fixture
from its synthetic feed cache.

The complete captures matched across processes 433362 and 433539. The rerun
in 434088 and 434277 produced the same comparison document byte for byte.
The six common cases also match the earlier exploratory observations. The
first exploratory peer failed when the original asked for the middle name
after receiving the complete chain. The original default forwarder sets its
zone cut to the current question, which lets it resolve each target through
the applicable authority or forwarder. The corrected peer serves each
suffix and records every actual request.

[Locked inputs](cname-inputs.json) · [Paired reference](cname-reference.json)

| Case | Original reply | Forwarder queries |
| --- | --- | --- |
| Block the final target | NXDOMAIN with both CNAMEs, the parent SOA and EDE 15 for the final target | Alias, middle, end |
| Block the target without EDNS | Same answer and authority with no OPT | Alias, middle, end |
| Block the middle target | NXDOMAIN with the first CNAME, the parent SOA and EDE 15 for the middle target | Alias, middle, end |
| Allow the middle name | Both CNAMEs and the terminal address | Alias, middle, end |
| Allow the original name | Both CNAMEs and the terminal address | Alias, middle, end |
| No matching block | Both CNAMEs and the terminal address | Alias, middle, end |
| Block the final target with CD set | Same NXDOMAIN as the first case with CD cleared | Alias, middle, end |
| Block the original name | NXDOMAIN with the parent SOA and EDE 15, with RA clear | Zero during the observed request and the 50 ms wait |

The comparator rejected a suppressed peer call with a retained reply, a
changed CNAME target with retained section counts and reused process evidence.
Before the Rust change, the offline regression returned the unfiltered address
for the first case. It now matches all eight replies as decoded DNS messages,
including the original question, flags, record order, TTLs and EDNS data.
The candidate test observes one call to its injected complete-chain resolver
on the recursive paths and zero calls on the direct-block path. The original
forwarder socket counts measure work within the resolver. Candidate network
counts, cache origins, response tags, statistics, and independent
Advanced Blocking app integration remain open.

```sh
tools/reference/capture_cname_policy.sh
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-engine --test feed_refresh cname_policy_matches_original_chain_and_client_reply --locked --offline
```
