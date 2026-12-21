# Synthetic parent chain for the algorithm-19 DoT replay

The root and `example.` use synthetic Ed25519 keys with tags 51541 and 25929.
Their DNSKEY, DS, RRSIG and NSEC records were produced with the VeriSign MTL-LDNS
fork at `dab78dd7286e2922ed1ad0fb5141bc5f637438bb`. The child is the existing
[MTL-NSD signed zone](../q044-mtl-nsd/signed.zone). Both parent variants are
signed. The last hex digit of the child's SHA-256 DS digest differs in
`example-bad-ds.zone`. This isolates the delegation mismatch from parent
signature verification.

To check each signed zone with the pinned fork, extract its apex DNSKEY
line to a temporary file and run `ldns-verify-zone -k KEYFILE ZONEFILE`.
The DoT replay independently computes both DS links from public DNSKEY data.
Only the root public key is installed in the fixture-enabled Rust resolver.
