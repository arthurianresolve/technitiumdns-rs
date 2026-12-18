# S05-MULTI-EDE-BOUND: pinned original TCP observation

The [frozen input](resolver-multi-ede-bound-inputs.json) sends one DNS A query
to the pinned Technitium server through the original Advanced Forwarding app.
Two isolated TCP forwarders receive the query and each sends a complete
41,020-byte SERVFAIL packet containing one 40,960-byte EDE text, with codes 22
and 23 respectively. Each peer packet fits the 16-bit TCP DNS frame length and
the OPT RDLENGTH. The exact peer replies are independently parsed and checked
by the [comparator](../../tools/reference/compare_resolver_multi_ede_bound.py).

The two independent original-server processes both observed a client TCP read
timeout (`OperationCanceledException`) with **no response frame**. Both server
logs contain `System.OverflowException` at pinned
`DnsResourceRecordData.WriteTo:104`, reached from
`DnsDatagram.WriteToTcpAsync:1144` and
`DnsServer.ProcessStreamRequestAsync:2336`. Both controlled peers sent their
packets. The runner does not inspect the server's internal merged diagnostic
list or direct cache state, so it does not prove which internal EDE entries
survived aggregation. The measured client outcome is a timeout, not a received
oversized packet.

The [normalized report](resolver-multi-ede-bound-reference.json) is bound to
source commit `0c05dae341ae32b4425c336b8778788242bbbd02` and the two
pinned upstream revisions. It records process IDs 36418 and 36512, actual
loaded assembly digests, runner DLL SHA-256
`cc92790905b979cf81e826ad0e9d896bab33312bab87f013c9831e8f31428860`,
the typed peer and client results, the exception category and source sites,
and the two server-log SHA-256 digests. The report SHA-256 is
`95dda002c20290757077d1175779448a4dbb692ea3a030cad1094dc6918b8779`.
Eight deliberate changes to payload, peer count, client result, exception,
assembly digest, source digest, process independence and namespace isolation
were rejected. Distinct process IDs and each namespace's separation from the
parent establish isolated runs; sequential namespace inode reuse is allowed.

An initial run under ignored
`.reference/resolver-multi-ede-bound-runs/run.WCpm9s` captured the same timeout
and server overflow but the comparator incorrectly required different
namespace inode numbers for sequential runs. That failed observation remains
ignored. The corrected strict run is
`.reference/resolver-multi-ede-bound-runs/run.5nEFXk`; its raw packet captures,
server logs and configurations also remain ignored.

```sh
bash tools/reference/capture_resolver_multi_ede_bound.sh
python3 -B tools/reference/compare_resolver_multi_ede_bound.py \
  --report evidence/s05/resolver-multi-ede-bound-reference.json
```

The Rust wire boundary has a separate synthetic regression that trims the
oldest diagnostic tail to keep SERVFAIL encodable. An exact-input Rust daemon
comparison and independent adjudication are still pending. This original
observation supports the need for a bounded diagnostic response, but it does
not by itself establish the Rust candidate's client result or S05 acceptance.
