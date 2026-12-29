# Optional DNSCrypt v2 transport

This is a Rust-specific extension to the [architecture](Technitium-Rust-Architecture.md). It has a separate verification track. S03–S06 acceptance records cover their original scope. S07 remains planned. The [UPDATE](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s07/UPDATE-PERMISSION.md) and [AXFR/IXFR](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s07/ZONE-TRANSFER.md) captures document preparatory tests of the original server. Rust implementation awaits S05/S06 acceptance. The [December review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md) records functional passes and two open release gates, decision coverage and operating-load acceptance. Keep the extension opt-in.

## Build and configuration

Build the Linux daemon and offline utility with Rust 1.99.1 from the workspace root.

```sh
cargo build --release --locked -p tdnsd -p tdns-dnscrypt --features tdnsd/dnscrypt
```

A default build of tdnsd excludes the DNSCrypt client, listener and crypto dependencies. A workspace build also builds the independent protocol crate and key tool. The Rust production path uses RustCrypto crypto_secretbox for the KDF and authenticated encryption, curve25519-dalek 5.1 or later in the 5.x series for X25519 and public key checks and ed25519-dalek for certificate signing and verification. It reuses getrandom, zeroize, base64, Hickory and Tokio. The independent AdGuard peer is an optional development tool.

The [algorithm review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DNSSEC-ALGORITHM-REVIEW.md) retains
Ed25519 for DNSCrypt certificates because the protocol fixes that signature
format. ECDSA P-384 is a separate DNSSEC validation control, not a DNSCrypt
certificate replacement.

### Forwarding

Use a DNSCrypt stamp from a trusted source. The stamp pins a provider verification key, a provider name and a numeric endpoint. Its properties do not set DNSSEC policy. A minimal resolver JSON file looks like this after replacing the placeholder.

```json
{
  "views": [{
    "clients": "127.0.0.1/32",
    "default": {
      "mode": "dnscrypt",
      "stamp": "sdns://REPLACE_WITH_DNSCRYPT_STAMP",
      "validate": true
    }
  }]
}
```

Pass the file to tdnsd with `--resolver-config resolver.json` and configure a listener. The same target works for conditional routes and named forwarders. An optional source IP must match the stamp address family. Omit address, roots and tls_name. The AdGuard file importer recognises DNSCrypt stamps and preserves DNSSEC settings. Importing policy data does not instantiate a daemon backend. Other stamp types and relay chains are outside this implementation.

The client sends a provider TXT request before encrypting application traffic. It verifies the signature and validity interval, prefers XChaCha20-Poly1305, then compares serials within the selected suite. XSalsa20-Poly1305 is supported for interoperability. Discovery and application exchanges share a deadline. An authenticated truncated UDP answer triggers a new encrypted TCP query with a fresh nonce. Only discovery can use plaintext. The resolver keeps its existing cache partition and validation pipeline.

### Listeners and rotation

The following example generates disposable material for a loopback listener. In production keep the provider seed on the issuing host and distribute only the public stamp and protected resolver bundle. Never commit generated files.

```sh
umask 077
key=target/release/tdns-dnscrypt-key
dir=$(mktemp -d)
"$key" init "$dir/provider.seed"
stamp=$("$key" stamp "$dir/provider.seed" 127.0.0.1:5443 2.dnscrypt-cert.example)
now=$(date +%s)
"$key" issue "$dir/provider.seed" "$dir/current" 1 "$now" "$((now+86400))"
"$key" issue "$dir/provider.seed" "$dir/next" 2 "$((now+75600))" "$((now+162000))"
cat "$dir/current" "$dir/next" > "$dir/bundle"
target/release/tdnsd --dnscrypt-listen 127.0.0.1:5443 \
  --dnscrypt-stamp "$stamp" --dnscrypt-bundle "$dir/bundle" \
  --resolver-config resolver.json
```

The example requires a configured resolver.json. The listener supports authority-only operation by omitting the resolver option and supplying the normal authority configuration. Public and bound addresses can differ under NAT.

Each bundle record consists of a 124-byte signed certificate followed by its 32-byte resolver secret. Concatenate up to eight records. Issue fresh keys with increasing serials and overlapping UTC validity periods, each at most 86,400 seconds. The highest currently valid serial per suite is advertised. Clients with an older valid certificate can still use it while it remains in the bundle.

Replace the file atomically and send SIGUSR2 to the running daemon. SIGHUP reloads forwarding policy in legacy forwarding mode or authority data when both native authority flags are configured. The CLI currently makes these modes mutually exclusive, and SIGHUP does not reload the DNSCrypt bundle. A rejected update leaves the last loaded bundle active. Retain all unexpired records unless deliberately withdrawing a key. Removing a record withdraws it immediately for new requests. A timer prunes expired records and cached shared keys. Remove expired material from disk separately. Monitor the schedule and provision successors before the last certificate expires. The service does not issue its own certificates. With no valid certificate the DNSCrypt listener stops answering until a valid reload.

**Signal behaviour on Linux.** On `SIGUSR1` the [daemon](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdnsd/src/main.rs#L1017-L1028) prints transport counters, followed by [native resolver counters](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/counters.rs) when `--resolver-config` is active. With `--resource-report` it appends a [resource snapshot](Technitium-Material-Improvements.md#resource-reports). `SIGUSR2` prints client-admission counts and, with a [DNSCrypt listener](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdnsd/src/dns.rs#L242-L286), requests a key-bundle reload. Check the bundle before sending the signal. A snapshot alone cannot confirm reload success.

DNSCrypt UDP and TCP participate in [shared encrypted-client admission](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/CLIENT-FAIRNESS.md) alongside DoT, DoH and DoQ. The limits distinguish connections, requests and cold resolver waiters. Source ports do not create separate client identities.

### Local management

Add `--dnscrypt-admin ACCESS_FILE` alongside the three listener arguments. Open [the loopback panel](http://127.0.0.1:8053/dnscrypt) on the daemon host, adjusting the numeric address and port for `--admin-listen`. Without the access file the panel and its API are unavailable. Use a trusted local machine. The listener speaks HTTP and must stay on loopback. Do not publish it through a proxy.

Create the file in a private directory as the daemon account. The following creates two independent 256-bit tokens without printing them or overwriting an existing file.

```sh
(umask 077 && python3 - <<'PYTHON'
import secrets
with open("dnscrypt.access", "x", encoding="ascii") as output:
    for _ in range(2):
        print(secrets.token_hex(32), file=output)
PYTHON
)
```

The first line grants read access and the second grants read and reload access. Use exactly 64 hexadecimal characters followed by LF on each line. Keep the file private, with mode 0600 or 0400. Distribute each role separately via a secure local channel. Restart the daemon to rotate access tokens. The browser keeps the entered token in the current page. Clear it after use.

The static HTML and script contain no configuration. The authenticated `GET /dnscrypt/status` returns the public stamp, suite, serial, validity times and reload permission. The panel computes schedule labels using the browser clock. `POST /dnscrypt/reload` accepts an empty body and reloads the configured path only. Both endpoints require an Authorization header with a Bearer token and the numeric listener Host including port. A missing or invalid token returns 401, a reader write 403, a rejected bundle 409 and a busy channel 503. Recheck status after any interrupted request. Operator and SIGUSR2 reloads share a serialized path. Audit output records the source and public schedule on success, and the rejection on failure. Shared role tokens do not provide individual attribution. The future S09 account system needs separate verification.

## Verification plan

Use the [pinned classical protocol vectors](https://github.com/DNSCrypt/dnscrypt-protocol/blob/6f7f1bd73176083fd8e85dabfa75d90fcfd8a8aa/draft-denis-dprive-dnscrypt.md) and independent peers. Track compatibility observations separately from pinned Technitium results. A signed zero query identifier from AdGuard's library is accepted on direct client connections. Local bundles reject identifiers starting with seven zero bytes. There is no relay, post-quantum profile or automatic provider-key rollover.

| Case | Expected observation | Evidence or open gate |
|---|---|---|
| S03-DC-001 | Signed certificate, known query ciphertext and decrypted answer agree with the published vector | published_classical_packets |
| S03-DC-002 | Wrong provider, changed signature, invalid interval, mismatched key, duplicate entry, bad padding and invalid public key are rejected | bundle_authenticity_and_validity and invalid_key_and_padding_are_rejected |
| S03-DC-003 | Allow an older valid key during overlap. Drop replays across UDP, TCP and reload. Bound keys to 512 and recent nonces to 8192 per listener | overlap_and_replay_survive_replacement and bounded_state_evicts_oldest_entries. Replay history is finite and process-local |
| S03-DC-004 | Encrypted UDP answer fits its request. TC retains ID and question. TCP retry stays encrypted | Passed the packet budget test and [Q021 signed truncation](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#functional-results) twice |
| S03-DC-005 | Resolve the fixture through dnscrypt-proxy in default and forced TCP modes with dnsdist and Unbound upstream | The [independent chain](#s03-dc-005--independent-client-and-server-chain) returned 192.0.2.9 twice in each of the [four combinations](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#functional-results). Forced TCP covers the proxy-to-daemon leg. |
| S04-DC-001 | DNSCrypt stamps round-trip. Invalid reload retains prior rules and validation | stamp_round_trip_and_bounds and dnscrypt_stamp_import_is_atomic |
| S05-DC-001 | Reject mixed endpoints. Failed discovery exposes only the provider question | dnscrypt_route_requires_one_pinned_endpoint and failed_discovery_sends_only_the_provider_question |
| S05-DC-002 | AdGuard UDP and TCP clients receive the fixture A record through tdnsd. Both upstream suites use the configured source and retry TC via TCP | [IPv4, IPv6 and signed view matrix](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#functional-results) passed twice. [Source removal and restoration](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#q031-namespace-replay) passed twice on GitHub. The merged daemon also accepts a DNSCrypt-only listener with a legacy UDP upstream and custom ingress limits (`s05_dc_002_dnscrypt_only_listener_is_valid_with_udp_upstream`, `s05_dc_002_dnscrypt_only_listener_accepts_ingress_limits`) |
| S09-DC-001 | Restrict configuration, export only public stamp material and audit key changes | Passed loopback HTTP and script tests for [local management](#local-management). S09 account integration remains separate |
| S14-DC-001 | Invalid replacement retains serial 1. Valid overlap publishes serial 2 without restart | Passed real expiry, restart, withdrawal, restoration and deterministic clock steps. See admin.py and dnscrypt_clock_steps_and_withdrawal |
| S15-DC-001 | Compare cold and warm latency, CPU, RSS, replay eviction and saturation with the same listener limits | [Three trials per path](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#s15-dc-001-transport-measurements) and bounded replay eviction complete. Matched-load release approval remains open |

Before compiling the observer, run `python3 -B tools/decision-coverage/dnscrypt.py --freshness` from the repository root. This checks source binding only. For MC/DC, reproduce [DC-TRACE-2](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#decision-evidence) and reconcile the [open decisions](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/DECISIONS.md). Inventory actual condition occurrences in certificate selection, key admission, reply binding, retry and reload decisions. Retain unmatched decisions and record each independent pair with input, outcome and source revision. Unit test counts do not measure decision coverage.

### Local branch integration

The [release capture at `6d33d34d`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#decision-replay-at-6d33d34d) refreshed the administration inputs after forwarding reload. An independent build reproduced all 75 site maps and both event digests. The protocol input digest stayed the same. Independent review remains open.

**28 December 2026.** The [release capture at `b739d05e`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#decision-replay-at-b739d05e) replaced the protocol and administration records after both [source checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/tools/decision-coverage/dnscrypt.py) failed at `5e35e376`. An independent build reproduced both reports. All 75 site maps and both event digests matched the [previous replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#decision-replay-at-bfa32aea). Both input digests matched that checkout. Independent review of compiled conditions remains open.

The [release capture at `056dcffc`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#decision-replay-at-056dcffc) and its independent replay reproduced both sections for that build. They superseded the [older record](https://github.com/arthurianresolve/technitiumdns-rs/blob/0486d568/evidence/dnscrypt/decisions.json), which failed both input checks at `9e7819a3` after the lockfile change. The [161 DNSCrypt-enabled daemon tests](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/VALIDATION-2026-12-24.md) retain their separate functional scope.

The `S05-DC-002` regressions cover two checks that initially omitted DNSCrypt-only listeners during integration with `f2cea2a`, `60fcb21` and `08524f4`. Both passed after validation included those listeners for legacy UDP upstreams and custom ingress limits. The management fixture supplies default ingress limits to `Config::bind`. The [interoperability, signed-view and performance trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md) apply to their recorded builds.

The [DNSCrypt decision record](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/decisions.json) was refreshed for [vendored DNSSEC changes](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/SOURCE-REFRESH-999407E.md), [wildcard UDP](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/SOURCE-REFRESH-OXIDNS.md) and [EtchDNS forwarding at `f81a7e3`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/DECISIONS.md). The [DoQ and native cache update](https://github.com/arthurianresolve/technitiumdns-rs/commit/0486d56823363fd01c7e7576663475c7f1dfcce2) changed both workspace digests. Only the administration section had different decision inputs and different digests for the plain and instrumented executables. Both event digests and all 75 site maps matched [the `1a2b87c` record](https://github.com/arthurianresolve/technitiumdns-rs/blob/1a2b87c8ef0d434866f767bb1caf19b033c1d12f/evidence/dnscrypt/decisions.json). See [decision coverage](Technitium-Rust-Decision-Coverage.md#scope-before-measurement) for the protocol and administration breakdown.

Repeat the [input check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/tools/decision-coverage/dnscrypt.py) after changes to the lockfile, manifests, vendored code, daemon or observer. Decision mapping, skipped-input proofs and independent review remain open.

DNSCrypt and S05/S06 acceptance remain scoped to their separately reviewed evidence.

### Reproduce

```sh
cargo test --locked --workspace
cargo test --locked --workspace --features tdnsd/dnscrypt
cargo clippy --locked --workspace --all-targets --features tdnsd/dnscrypt -- -D warnings
cargo build --locked --workspace --features tdnsd/dnscrypt
```

For independent interoperability, use Go 1.27.5 to compile the pinned development peer and Python 3 on Linux. Run inside a loopback test environment. Override the target path if CARGO_TARGET_DIR is set.

```sh
tmp=$(mktemp -d)
(cd tools/transport/dnscrypt && go build -mod=readonly -o "$tmp/peer" .)
for pass in 1 2; do
  timeout 40 python3 tools/transport/dnscrypt/interop.py "${CARGO_TARGET_DIR:-target}/debug" "$tmp/peer" || exit 1
done
```

The peer uses AdGuardTeam/dnscrypt v0.0.3. It answers UDP with TC and TCP with 192.0.2.9. The runner checks the source 127.0.0.2, both transports, serial transitions and answer contents. It disables local validation for these synthetic unsigned answers. Keep independent peer logs free of generated secrets.

### S03-DC-005 · Independent client and server chain

Run `timeout 65 python3 -B tools/transport/dnscrypt/chain.py target/debug` after the feature build, with DNSCrypt-enabled dnsdist and Unbound plus dnscrypt-proxy on PATH. Use a disposable Linux environment with loopback and no dependency on public DNS. The reference services run as child processes using temporary files. No system configuration is changed. Each run creates fresh identities.

On 17 December 2026 the initial dnscrypt-proxy 2.1.8 discovery timed out. Its legacy padding uses a root additional record with type and class zero. The decoder reported IncorrectRDataLengthRead. The Rust regression legacy_proxy_padded_discovery covers the complete provider question and padding envelope. It also checks changed counts, name, lengths, option code and padding. Only this discovery path accepts the legacy form. Decoding also checks for trailing bytes.

The corrected Linux run returned the fixture answer 192.0.2.9 in all four combinations of dnscrypt-proxy 2.1.8 default or forced TCP and dnsdist 1.9.16 or Unbound 1.26.2. Unbound was built with --enable-dnscrypt and used the default loopback interface. The forced TCP setting applies to the proxy-to-daemon leg. The AdGuard test separately exercises upstream TCP retry. These observations cover interoperability with synthetic unsigned data. The following checks extend the unsigned matrix.

### Signed forwarding, administration and load

Run on disposable Linux loopback with the independent binaries above. Use Rust 1.99.1, Go 1.27.5, Python 3 and Node 24. Keep the private-root binary separate from release packages. Use normal Python assertion mode. The namespace controller in [Verify](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/.github/workflows/verify.yml) runs Q031 twice in a fresh network namespace, dropping privileges before the peer driver starts.

```sh
set -eu
tmp=$(mktemp -d)
tools=tools/transport/dnscrypt
bins=${CARGO_TARGET_DIR:-target}/release
(cd "$tools" && go build -mod=readonly -o "$tmp/reference" ./cmd/reference && go build -mod=readonly -o "$tmp/peer" .)
cargo build --locked --release -p tdnsd --features dnscrypt,tdns-resolver/fixture-roots
cp "$bins/tdnsd" "$tmp/fixture"
cargo build --locked --release -p tdnsd -p tdns-dnscrypt --features tdnsd/dnscrypt
node "$tools/admin_test.mjs"
for pass in 1 2; do
  timeout 25 python3 -B "$tools/admin.py" "$bins"
  timeout 60 python3 -B "$tools/signed.py" "$tmp/fixture" "$tmp/reference" "$bins/tdns-dnscrypt-key"
  timeout 40 python3 -B "$tools/interop.py" "$bins" "$tmp/peer"
  timeout 65 python3 -B "$tools/chain.py" "$bins"
done
CARGO_TARGET_DIR="$tmp/observer" python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B "$tools/benchmark.py" "$bins" "$tmp/reference" > "$tmp/runs.jsonl"
python3 -B "$tools/report.py" < "$tmp/runs.jsonl"
```

Compare all rows with the [transport measurements](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md#s15-dc-001-transport-measurements). Keep the proxy client path separate. Treat lost or missing trials as evidence requiring investigation. Re-run after changes to the protocol, admission, resolver, credentials or independent tools.
