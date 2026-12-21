Extract this Linux GNU test bundle and run `./bin/tdnsd --admin-listen 127.0.0.1:0`.
The process prints the selected port and serves `GET /healthz` over loopback.
Send SIGTERM or use Ctrl+C to stop it. The binary has no .NET runtime dependency.

The matching source and Cargo lockfile are in the technitiumdns-rs repository.
Build from the revision that produced the archive using
`cargo +1.99.1 build --release --locked -p tdnsd`. The notices directory records
the packages compiled by the release build, including build tools, and ships
their upstream licence files.

From the source checkout, run `python3 packaging/linux/smoke.py ARCHIVE` to
exercise the package as an unprivileged user in a disposable install root
with loopback access. `S14-PACKAGE-001` checks `/healthz`, authoritative UDP
and TCP answers, persisted authority state, failed activation on occupied
DNS UDP and admin TCP ports, rollback and removal of the activation link. It
retries the same DNS port after release and checks resolver and system trust
configuration before and after the rehearsal.

Pass `--baseline PREVIOUS_ARCHIVE` to compare two independently produced
versions. Verify CI rehearses the lifecycle using the same archive twice.
The [Verify run at `1b60960`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50863498108/job/156991262566)
passed the same-archive rehearsal with the occupied admin port case.
System service manager integration and installed management API rollback
remain separate S14 checks.
