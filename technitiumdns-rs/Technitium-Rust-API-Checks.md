# S09 management API checks

**Revision 0.5. All eight scenarios are planned.** Use the [pinned API guide](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/APIDOCS.md) for documented intent, the [route inventory](Technitium-Rust-API-Route-Inventory.tsv) for registration and paired .NET captures for observable behaviour. Keep disagreements visible. Follow the [verification protocol](Technitium-Rust-Architecture.md#6-behavioural-verification).

## Reading the matrix

The [DNSCrypt loopback endpoints](Technitium-Rust-DNSCrypt.md#local-management) are Rust extensions outside this pinned inventory. S09-DC-001 checks role separation, denial without dispatch, public status, reload audit and preservation after a rejected write. Repeat these checks with named identities, revocation and individual audit attribution when the shared S09 backend replaces the local tokens. See the [extension review](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/dnscrypt/REVIEW.md#functional-results).

The [contract matrix](Technitium-Rust-API-Contracts.tsv) expands 142 dual-method registrations and three POST-only registrations into 287 unique cases. Use `case_id` for replay and `scenario` for a focused regression where applicable. Keep observed results in run records. Every `runtime` entry starts as `unverified`.

| Evidence | How to read it |
|---|---|
| Server | Join `source_line` to [DnsWebService.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L2086-L2262) and the inventory for handler and registration. Check the fallback separately as `S09-FALLBACK` with an unknown synthetic path and unsupported methods. |
| Guide | `guide_line` locates a URL or obsolete mention in APIDOCS.md. Of 145 distinct paths, 139 have primary URLs, two are obsolete aliases and four are unlisted. Test both aliases against their current counterparts. For unlisted paths, review the handler and authorisation before proposing support. |
| Transport | `request` and `success` describe the guide's inputs and successful response format. `form` means URL-encoded fields. Zone creation permits a multipart file on POST. A dash means no applicable documented shape or no mapped evidence. Test error handling separately, including JSON errors on download routes. |
| Rust client | `client_path` and `client_source` identify 64 distinct POST path literals and first source locations in `technitium` 0.4.0. There are 62 exact path matches and two alternatives in scenarios 001 and 002. A dash makes no claim about other clients or dynamically constructed requests. |

The five `post-only-in-guide` GET rows cover zone import, allowed and blocked list imports, app configuration writes and cluster join initialisation. Run these GET probes individually in disposable state alongside the documented POST. For zone import try plain text and multipart separately. Use URL-encoded forms for the other four. Record any side effects even when the response reports failure. Keep undocumented methods out of ordinary client workflows pending review.

## Test method

- Use two isolated reference instances and a disposable Rust instance with identical synthetic state. Restore before each independent variant. Identify every observation by scenario, variant, method, path and run. Apply allowed and denied roles separately for privileged actions. Confirm denied writes leave the protected resource unchanged.
- Capture the raw HTTP exchange and application state independently. Compare HTTP status, content type, relevant headers, typed payload and effects after each step. Retain the first differing field. Timeouts and missing observers leave evidence incomplete. Freeze expectations only after repeatable reference runs and review.
- Exercise the request shapes below with a project-owned HTTP driver. Optionally run [technitium 0.4.0](https://docs.rs/crate/technitium/0.4.0) unmodified against both implementations from a separate test workspace with a pinned lockfile. Check the build on Rust 1.99.1 before adoption. Keep this client outside production and required CI. Count actual requests, disable automatic retries and reauthentication for single-attempt checks, and report client limitations separately. Never issue an extra write to reconstruct a response.
- In the HTTP adapter, distinguish missing fields from explicit false, zero, empty and permitted null values. Model recursion as an enum and record data by type. Preserve unknown response fields for raw comparisons. Separate transport errors, JSON envelopes and binary downloads. A client returning success without the payload cannot verify that payload.

## Mandatory scenarios

### S09-API-001 Zone conversion

Start with an unsigned primary `api.test`. Compare `/api/zones/convert` with `type=Forwarder` against the client's `/api/zones/convertType` with `newType=Forwarder`. Keep `zone=api.test` fixed. Cross the two parameter names and paths to isolate each difference. Read back the zone type and records. Capture fallback behaviour independently before considering any alias.

### S09-API-002 Dashboard statistics

Seed identifiable hourly and daily statistics in disposable storage. From identical snapshots exercise `/api/dashboard/stats/deleteAll` and the client's `/api/dashboard/stats/delete`. Compare the targeted counters immediately and after restart. A successful response with unchanged seeded data cannot prove deletion.

### S09-API-003 Owner and zone selection

Give `a.api.test` and `b.api.test` distinct A records. Query `/api/zones/records/get` for the first owner with `listZone` omitted, false and true. The [client’s owner-specific call](https://docs.rs/technitium/0.4.0/src/technitium/api/records.rs.html#28-37) sends true. Compare the complete owner, type and data sets, including apex records where present. Reject a replay that loses the sibling in a zone-wide result.

### S09-API-004 Recursion policy

Start with a known policy. Exercise `/api/settings/set` using `Deny`, `Allow`, `AllowOnlyForPrivateNetworks` and `UseSpecifiedNetworkACL` for `recursion`, then separately use the client's Boolean `enableRecursion`. Read `/api/settings/get` after each change and after restart. Confirm the effective policy using controlled queries from permitted and restricted test networks. A Boolean cannot represent every policy.

### S09-API-005 Omitted update TTL

Configure the ordinary default to 120 seconds and start with an A record at 10 seconds. Change its address via `/api/zones/records/update` once without `ttl` and independently with `ttl=30`. Verify omission in the request. Compare `updatedRecord`, independent API read-back and direct authoritative answers. Repeat for NS and SOA with distinct defaults. Resolve the [guide's 3600-second statement](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/APIDOCS.md#L3826) against the [type-specific selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceZonesApi.cs#L4642-L4661) by capture.

### S09-API-006 Backup and restore

Give zones and DNS settings distinct markers. Compare `/api/settings/backup` with explicit section selection and with the client's omitted selectors. Inspect archive members and contents. Restore a known archive via multipart POST to `/api/settings/restore` with and without selectors into a different marked snapshot. Hold `deleteExistingFiles=false` fixed. Verify selected and untouched state after restart. Carry the results into S14 rollback testing.

### S09-API-007 Authentication and response envelopes

Use synthetic identities to compare v15 bearer authentication and compatibility form or query inputs on a permitted read. Exercise successful, denied, expired and second-factor-required cases on their applicable endpoints. Check HTTP status independently of `ok`, `error`, `invalid-token` and `2fa-required`. Redact credentials, tokens and sensitive diagnostics before retaining any report.

### S09-API-008 Application request formats

Compare the registered POST-only `/api/apps/install` and `/api/apps/update` using a controlled multipart fixture, missing file and wrong method. Check app identity and version before and after each request. Exercise `/api/apps/config/set` with `application/x-www-form-urlencoded` POST and the separately registered GET. Vary `config` between missing, empty and populated. Read back through `/api/apps/config/get`. Use a controlled app adapter for S09 and label its limits. Repeat with the actual S12 test app before claiming runtime interoperability.

## Offline drift check

Run the [read-only checker](../tools/check_api_plan.py) from the repository root with Python 3.9 or newer. It uses the standard library. The first command checks the plan alone. For upstream review supply the local DnsServer checkout with original file bytes. The last command adds optional source comparison against an unpacked client crate.

```sh
python3 tools/check_api_plan.py
python3 tools/check_api_plan.py --server "$DNS_SERVER_SOURCE"
python3 tools/check_api_plan.py --server "$DNS_SERVER_SOURCE" --client "$TECHNITIUM_CRATE_SOURCE"
```

- In S01 CI, check the audited inventory, unique IDs, guide categories, request and success formats, client mappings and Q013–Q020 links on plan changes. A skipped source comparison provides no drift evidence.
- On a reference update and at S15, run `--server` against the pinned checkout and separately against the proposed source. The checker compares Git blob IDs for APIDOCS.md and top-level `DnsServerCore/(Dns)WebService*.cs` files, including additions and removals. It checks route handlers, URL lines and obsolete aliases. Line-ending changes also trigger review. Changes in other modules still require the wider source audit and replay.
- For client upgrades, `--client` checks literal paths and first source lines in `src/client.rs` and `src/api`. Review request parameters, transport, retries and decoding separately. No Rust code is compiled or executed by this check.
- Treat a nonzero exit as a review requirement. Compare changed inputs, update the inventory and matrix together, retain retired IDs in history, reopen affected questions and repeat the [reference and candidate checks](Technitium-Rust-Architecture.md#acceptance-and-upstream-changes). Never refresh expected outputs automatically.
