# S05-STALE-002: TTL-zero scoped denial during stale refresh

Status: Rust candidate correction reviewed; pinned-original comparison and
integrated daemon replay still required. Q027 and S05 remain open.

The native resolver previously invalidated overlapping ECS covering entries
when a positive refresh had TTL zero, but left them eligible when the refresh
was a valid NXDOMAIN or NODATA with a covering SOA. A later client could
therefore receive an older broad A answer that contradicted the newer denial.
The correction applies the same invalidation to accepted negative answers
with a covering SOA. The TTL-zero denial is returned to its waiting client
and is never inserted into the cache. Disjoint scopes and RFC 7871 exact-source
entries remain intact. An empty NOERROR without a covering SOA does not evict
the older answer.

The [regression](../../crates/tdns-resolver/src/pool/tests.rs) exercises
NXDOMAIN, NODATA and CNAME-terminal NXDOMAIN with both fresh and stale broad
entries. It checks the unproven empty-NOERROR control and retained disjoint and
exact-source entries. The baseline `ef77f37ec7757bc46e643e6716f890db47ce5aab`
failed at `NXDomain, cname=false`; correction
`9c612d61bd9a9cca1fd0100dc19361bc16ca8a55` passed the same six-case
test. The ignored reproduction logs are retained at
`.reference/q027-zero-denial-pre-fix.YodPUr/` with SHA-256
`20c44f84761af53e46072b4337eae0c32139ad413bba61f57f60462fae15dcd0`
for `pre-fix.log` and
`8641b8808fcaca7015b33297b500ad923ec913b25566bd0133b1949e68682fa7`
for `post-fix.log`. The baseline archive used the same regression test against
the baseline source; its `pool.rs` and `reply.rs` blobs match that commit.
An independent code review found no defect in the narrow correction, and a
fresh Rust 1.99.1 run passed the focused test. The reviewer did not count an
earlier `--exact` invocation that selected zero tests.

Run the corrected focused test with:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_stale_002_zero_ttl_denial_invalidates_overlapping_stale_scope -- --nocapture
```

[RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5) bounds
negative cache lifetime by the SOA TTL and SOA.MINIMUM; a TTL-zero denial has
no reusable lifetime. [RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4)
describes refreshing cache state after a successful answer, while stale data
is retained for refresh failures. Applying that to overlapping ECS scopes is
an engineering inference, not a quoted protocol requirement.
[RFC 7871 §7.4](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.4)
notes that ECS negative-answer behavior has interoperability ambiguity. The
chosen invalidation rule is registered as a **potential compatibility
deviation**, with the original's exact schedule marked unobserved.

Next evidence: capture the same zero-TTL negative refresh, scopes, client
packets, direct cache state and peer work twice against the pinned original;
replay those inputs through the Rust daemon; compare the next covered and
disjoint reads. Independent behavior adjudication and a current integrated
S05 rerun are required before approval.
