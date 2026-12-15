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
through on one request in the group that has no feeds. This is reference
evidence for S04-EXPLAIN-002. Candidate regex replay and the S08 redaction
rerun remain open.

```sh
tools/reference/capture_policy_lists.sh --advanced-regex
python3 tools/reference/verify_evidence.py
```
