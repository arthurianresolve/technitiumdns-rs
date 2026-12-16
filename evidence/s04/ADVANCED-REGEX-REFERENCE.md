# S04 Advanced Blocking regex reference

The original app loaded five synthetic list files and two groups in fresh
processes 378475 and 378490. Both runs agreed on the group, allow decision,
and serialized replies for all 18 cases. The comparator rejected a changed
regex-list URL with the same address answer and reuse of a process.
[Case inputs](advanced-regex-inputs.json) · [Paired reference](advanced-regex-reference.json)

The address stays fixed while the cases vary the winning rule, group, type
and report settings. The observations cover explicit expressions, two regex
block feeds, one regex allow feed, and precedence against explicit domains,
hosts feeds and Adblock rules. Regex list attribution preserves the first
matching pattern and feed URL. The request owner retains case in the mixed-case
question. Reports retain the pattern's capitalization even when matching
ignores case.

The pinned app answered 14 requests, allowed three by exception, and fell
through on one request in the group that has no feeds. The Rust daemon
matched all 18 cases over UDP and repeated the default-source cases over TCP.
The policy-only replay clears RA for two reporting-disabled replies and uses
REFUSED when the original app leaves the query for a resolver. The candidate
also verifies EDE data independently of the address and SOA records.

The Rust matcher compiles each source into an ordered regex set with
case-insensitive matching and single-line behavior. It caps a set at 4,096
patterns, each at 4,096 UTF-8 bytes, with a 2 MiB limit on the compiled
expression and a 128 KiB DFA cache limit. The supported syntax follows
[Rust regex 1.13.1](https://docs.rs/regex/1.13.1/regex/). Backreferences and
lookaround are outside that syntax. Invalid or unsupported patterns reject a
new feed revision as a unit. The original validates each line independently
and can load formats that use .NET-specific features. The Rust retention
test checks the cache bytes and matching order before and after restart.
Compatibility of other expression forms and S08 redaction remain open.

```sh
tools/reference/capture_policy_lists.sh --advanced-regex
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline advanced_q023
cargo +1.99.1 test -p tdns-policy --test refresh --locked --offline q022_rejected_regex
```
