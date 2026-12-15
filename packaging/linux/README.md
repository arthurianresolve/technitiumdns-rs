Extract this Linux GNU test bundle and run `./bin/tdnsd --admin-listen 127.0.0.1:0`.
The process prints the selected port and serves `GET /healthz` over loopback.
Send SIGTERM or use Ctrl+C to stop it. The binary has no .NET runtime dependency.

The matching source and Cargo lockfile are in the technitiumdns-rs repository.
Build from the revision that produced the archive using
`cargo +1.99.1 build --release --locked -p tdnsd`. The notices directory records
the packages compiled by the release build, including build tools, and ships
their upstream licence files.
