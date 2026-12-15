S00 reference tooling runs separately from future Rust builds. It uses Python 3,
a private .NET 10 SDK and the original upstream projects. No DNS service is started.
The ordinary offline verifier needs Python's standard library only.

From the repository root:

```sh
bash tools/reference/bootstrap.sh
python3 -m unittest discover -s tools/reference -p 'test_*.py' -v
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

Bootstrap preserves existing checkouts and rejects a different pin or tracked
changes. It installs SDK 10.0.405 only into `.reference/dotnet`, using Microsoft's
installer without editing PATH or host defaults. Prerequisites are Git, curl,
Python 3, bash and the platform libraries required by .NET 10. Network access is
needed for initial source, SDK and NuGet downloads. The recorded runtime is
10.0.16. Source, package cache, CLI state and raw observations stay in `.reference`.
The runner's generated bin/obj directories are ignored too.

The first capture creates package locks. Subsequent reproductions copy the
submitted `evidence/s00/locks` into the pinned source trees and enforce locked
restore. Runner dependencies are also locked. A changed graph must fail rather
than silently replace the recorded graph. The library projects build in Release,
AnyCPU with deterministic compilation and stable source path mapping. An explicit
full Rebuild verifies six project DLL digests in the same absolute directory.
This does not prove cross-host or cross-SDK identity.

The exact executed arguments, exit codes and output digests are in
`evidence/s00/commands.json`. Unredacted commands and stdout/stderr remain in
`.reference/evidence/commands.jsonl`. Preserve this directory before reexecution:

```sh
mv .reference/evidence .reference/evidence-previous
python3 tools/reference/s00.py
```

Choose an unused archive name. The script refuses to overwrite a previous run.
It checks 576 ledger blobs, original-project builds, server ResolveReferences,
server copies, actual loaded reference identities and the assembly bound to
ZoneFile. All loaded assemblies, including framework assemblies, are inventoried.
The four non-Net references are explicitly loaded for identity auditing; that is
not evidence of use by the TTL methods. The server assembly is loaded as metadata;
no server object, socket or service is created. The published release was not tested.

Each capture invokes a fresh process with the unmodified seed JSONL. stdout holds
only typed outcomes. JSON decoding and operation validation sit outside the
upstream exception boundary. Only FormatException and OverflowException from the
upstream call can become outcomes; process failure, timeout or corrupt input is a
harness failure. The upstream library's evaluated arithmetic setting is recorded
separately from the runner's checked setting. The assembly control corrupts only
the expected Net digest and requires rejection, empty stdout and no provenance
file. Comparator controls report the actual rejection reason separately.

`evidence/s00/observations.json` is a structurally inspected extraction of the 24
synthetic inputs and paired typed outcomes, not a raw capture or an accepted
baseline. Review must explicitly approve the exception category, answers and
expected-byte digest before freezing. Current category mapping preserves the full
.NET name `System.FormatException`; the eventual Rust error name and overflow
policy remain review decisions. The offline verifier reconstructs both JSONL
streams in temporary files and repeats exact comparison and controls. It cannot
establish execution independence or confer acceptance by itself.

Raw observations, diagnostic streams, SDK/source trees, credentials and private
configuration must never be committed. Only inspected synthetic observations and
allowlisted provenance records belong in the repository. No production Rust code,
.NET production dependency, external skill dependency or MC/DC tooling is added.
