# Wire source review at the S03 pinned snapshot

This review uses `crates/tdns-wire/src/datagram.rs` at runtime commit
`b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`, default Linux features.
The exact file digest is retained in [the source-review table](shared-source-review.tsv).
All 172 exported wire spans now have proposed critical responsibilities.
That classification supplies no condition-pair or exclusion credit.

## Source constructs still requiring occurrence-specific evidence

The branch inventory does not establish a complete source decision inventory.
The following reviewed Boolean returns, assignments and callbacks lack their
own exported branch at these source coordinates, or are represented only by
an enclosing caller or pattern. They remain open. Direct field returns also
need a scope decision under the project's rule covering returned Boolean
values. An enclosing branch's observations cannot automatically cover a
callee or a per-record callback.

| Source decision ID | Source line | Required assessment or evidence |
| --- | ---: | --- |
| `SRC-WIRE-QR` | 169 | Request versus response comparison returned by `is_request` |
| `SRC-WIRE-OPCODE` | 173 | Standard-query opcode comparison returned by `is_standard_query` |
| `SRC-WIRE-RD` | 177 | Returned recursion-desired flag and its compiled occurrences |
| `SRC-WIRE-TC` | 181 | Returned truncation flag and its compiled occurrences |
| `SRC-WIRE-OPT` | 332 | Returned EDNS-presence predicate |
| `SRC-WIRE-CD` | 394 | Returned checking-disabled flag |
| `SRC-WIRE-AA` | 530 | Returned authoritative flag |
| `SRC-WIRE-MESSAGE-SIG-TYPE` | 328 | Per-record SIG/TSIG pattern inside the signature iterator |
| `SRC-WIRE-VALIDATED-DO` | 621 | Client DO selection in the validated renderer |
| `SRC-WIRE-VALIDATED-AD` | 625 | Assigned authentication predicate from trusted local validation status |
| `SRC-WIRE-VALIDATED-A-FILTER` | 629 | Per-record A-only retention when client DO is clear |
| `SRC-WIRE-PLAIN-BOGUS-A-FILTER` | 659 | A-only retention in the no-EDNS checking-disabled renderer |
| `SRC-WIRE-BOGUS-DO` | 679 | Client DO selection in the EDNS checking-disabled renderer |
| `SRC-WIRE-EDNS-BOGUS-A-FILTER` | 687 | Per-record A-only retention in that renderer |
| `SRC-WIRE-POSITIVE-A-PREDICATE` | 706 | Per-record A-type test inside the positive-answer search |
| `SRC-WIRE-CACHE-CLIENT-DO` | 734 | Client DO callback in simple cache-query eligibility |
| `SRC-WIRE-CACHE-QUESTION` | 736 | IN A question pattern in simple cache-query eligibility |
| `SRC-WIRE-POSITIVE-OPTIONS` | 768 | Inner allowed-option patterns in positive cache admission |
| `SRC-WIRE-NEGATIVE-OPTIONS` | 830 | Inner allowed-option match in negative cache admission |
| `SRC-WIRE-NEGATIVE-TTL` | 841 | Positive minimum-TTL comparison passed to `then_some` |
| `SRC-WIRE-REBIND-CLIENT-DO` | 861 | Client DO callback in positive cache rebinding |

This is an initial source-only list, not a closed denominator. Review the
other pattern arms, iterator loops, conditional methods and `?` exits as
well. Examples include the EDE fitting loop's encoding-result match and
the section reader's question loop and record-read failures. Keep unsupported
constructs visible until an applicable observer and occurrence mapping are
qualified. Functional decoder, response-shaping and cache replays remain
separate evidence.

## Pending source documentation correction

`WIRE-DOC-POSITIVE-CACHE` is open. The comment at lines 722–724 says responses
with diagnostics are left to the fuller cache. The actual positive-cache
guard at lines 767–775 permits ECS and EDE while rejecting other EDNS options.
The source classification records the guard's actual behavior. Correct the
comment to describe the current policy, then revalidate affected source
fingerprints and build/evidence freshness. This review keeps the qualified
runtime snapshot unchanged while the remaining source review proceeds.
It grants no behavior deviation or coverage exception.
