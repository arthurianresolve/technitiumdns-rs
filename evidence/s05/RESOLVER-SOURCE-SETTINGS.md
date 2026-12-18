# S05 source-setting admission: pinned original observation

The [synthetic input](resolver-source-settings-inputs.json) exercised the original
`DnsWebService` settings API and DNS peer path in two fresh network namespaces.
The [normalized result](resolver-source-settings-reference.json) records process
IDs `206179` and `206243`, .NET SDK `10.0.405`, three loaded reference assembly
identities and SHA-256 digests, the committed source and executed runner DLL
digests, eight rejected comparator mutations, each settings response/readback,
and the client and peer observations. Seven rows submitted settings; the
address-removal row only read back the prior setting. Both processes agreed. Raw JSONL, build
output and runtime configuration remain ignored under
`.reference/resolver-source-settings-runs/run.nAHgVr/`.

| Trial | Original API result and readback | Client and peer observation |
| --- | --- | --- |
| Select `192.0.2.11` | HTTP 200, `ok`, `[192.0.2.11]` | A `192.0.2.44`, one peer request from `.11` |
| Remove `.11` from `lo` | No API set call; readback still `[192.0.2.11]` | A `192.0.2.44`, one peer request from `.11` |
| Set `0.0.0.0` | HTTP 200, `ok`, `[0.0.0.0]` | A `192.0.2.44`, one peer request from `.10` |
| Set `224.0.0.1` | HTTP 200, `ok`, `[224.0.0.1]` | A `192.0.2.44`, one peer request from `.10` |
| Set `255.255.255.255` | HTTP 200, `ok`, `[255.255.255.255]` | A `192.0.2.44`, one peer request from `.10` |
| Restore `.11` on `lo`, then set `.11` | HTTP 200, `ok`, `[192.0.2.11]` | A `192.0.2.44`, one peer request from `.11` |
| Set `::ffff:192.0.2.11` | HTTP 200, `ok`, same IPv6 readback | No DNS trial |
| Set `fe80::1` without scope | HTTP 200, `ok`, same IPv6 readback | No DNS trial |

Every queried row had one observed peer request, a correlated successful A
reply, and no late peer request in the 100 ms observation window. The
post-removal source `.11` is a measurement of this running instance; the
capture does not identify whether an existing socket, kernel routing, or another
mechanism produced it. The `.10` source after unspecified, multicast and
broadcast settings is also a measured peer address, not proof of the fallback
mechanism. The two IPv6 values have acceptance and readback evidence only;
outbound IPv6 bind behavior was not tested. No production DNS infrastructure was
used.

The Rust [daemon egress record](RESOLVER-DAEMON-EGRESS.md) and
[`S05-SOURCE-ADMISSION` deviation](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
specify stricter source admission and fail-closed behavior. This capture closes
the previously missing original settings **acceptance/error response** for the
seven API submissions and one no-set removal/readback scenario. A matched Rust
management API request, original IPv6
outbound trial, restart/rebind trial, wider address matrix and independent
behavioral approval remain open. No S05 or S09 acceptance is claimed.

The first three harness runs failed before any settings observation: the
isolated output lacked the web root, the default dual-stack web bind collided,
and the login token was incorrectly read from a `response` object. Their raw
logs are retained in ignored `run.yqCoQT`, `run.AGpjvj` and `run.BVlW04`.
The final source pins the reference web root and loopback-only HTTP bind and
reads the actual top-level login token. These are harness corrections, not
original-server outcome changes.

Reproduce the two-process reference capture from the repository root:

```sh
bash tools/reference/capture_resolver_source_settings.sh
python3 -B tools/reference/compare_resolver_source_settings.py --report \
  evidence/s05/resolver-source-settings-reference.json
```
