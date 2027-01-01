#!/usr/bin/env python3
"""Check only Q046 resource-owner and observer inputs for source freshness."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import cache
import hashlib
from pathlib import Path
import re
import subprocess
import sys

from committed_sources import source_blobs
from rust_source_projection import SourceScopeError, normalize_rust, rust_symbols


ROOT = Path(__file__).resolve().parents[2]

# Literal files are intentional: a broad crate or vendor directory would make
# an unrelated feature change reopen this resource-counter comparison.
CAPTURE_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "crates/tdns-authority/Cargo.toml",
    "crates/tdns-cache/Cargo.toml",
    "crates/tdns-config/Cargo.toml",
    "crates/tdns-engine/Cargo.toml",
    "crates/tdns-policy/Cargo.toml",
    "crates/tdns-resolver/Cargo.toml",
    "crates/tdns-transport/Cargo.toml",
    "crates/tdns-wire/Cargo.toml",
    "crates/tdnsd/Cargo.toml",
    "vendor/hickory-net/Cargo.toml",
    "vendor/hickory-proto/Cargo.toml",
    "vendor/hickory-resolver/Cargo.toml",
    "crates/tdns-authority/src/lib.rs",
    "crates/tdns-cache/src/ecs_cache.rs",
    "crates/tdns-cache/src/lib.rs",
    "crates/tdns-config/src/connection_pool.rs",
    "crates/tdns-config/src/forwarding.rs",
    "crates/tdns-config/src/lib.rs",
    "crates/tdns-engine/src/lib.rs",
    "crates/tdns-engine/src/waiters.rs",
    "crates/tdns-policy/src/forwarding.rs",
    "crates/tdns-policy/src/forwarding/config.rs",
    "crates/tdns-policy/src/forwarding/index.rs",
    "crates/tdns-resolver/src/backend.rs",
    "crates/tdns-resolver/src/backend/child.rs",
    "crates/tdns-resolver/src/backend/diagnostics.rs",
    "crates/tdns-resolver/src/backend/encrypted.rs",
    "crates/tdns-resolver/src/backend/tls.rs",
    "crates/tdns-resolver/src/backend/udp.rs",
    "crates/tdns-resolver/src/config.rs",
    "crates/tdns-resolver/src/counters.rs",
    "crates/tdns-resolver/src/forwarder_resources.rs",
    "crates/tdns-resolver/src/lib.rs",
    "crates/tdns-resolver/src/native.rs",
    "crates/tdns-resolver/src/native_sockets.rs",
    "crates/tdns-resolver/src/persistent_cache.rs",
    "crates/tdns-resolver/src/pool.rs",
    "crates/tdns-transport/src/admission.rs",
    "crates/tdns-transport/src/connection_pool.rs",
    "crates/tdns-transport/src/connection_pool/exclusive.rs",
    "crates/tdns-transport/src/connection_pool/resources.rs",
    "crates/tdns-transport/src/dot_pool.rs",
    "crates/tdns-transport/src/doq_client.rs",
    "crates/tdns-transport/src/doq_client/pool.rs",
    "crates/tdns-transport/src/quic.rs",
    "crates/tdns-transport/src/quic_resources.rs",
    "crates/tdns-transport/src/lib.rs",
    "crates/tdns-transport/src/tls.rs",
    "crates/tdnsd/src/dns.rs",
    "crates/tdnsd/src/forwarding.rs",
    "crates/tdnsd/src/main.rs",
    "crates/tdnsd/tests/q046_resource_comparison.rs",
    "crates/tdnsd/tests/support/q046_peer.rs",
    "vendor/hickory-net/src/error.rs",
    "vendor/hickory-net/src/dnssec/mod.rs",
    "vendor/hickory-net/src/runtime.rs",
    "vendor/hickory-net/src/tcp/mod.rs",
    "vendor/hickory-net/src/tcp/tcp_client_stream.rs",
    "vendor/hickory-net/src/tcp/tcp_stream.rs",
    "vendor/hickory-net/src/udp/mod.rs",
    "vendor/hickory-net/src/udp/udp_client_stream.rs",
    "vendor/hickory-net/src/udp/udp_stream.rs",
    "vendor/hickory-net/src/xfer/dns_exchange.rs",
    "vendor/hickory-net/src/xfer/dns_handle.rs",
    "vendor/hickory-net/src/xfer/dns_multiplexer.rs",
    "vendor/hickory-net/src/xfer/mod.rs",
    "vendor/hickory-net/src/xfer/retry_dns_handle.rs",
    "vendor/hickory-net/src/lib.rs",
    "vendor/hickory-resolver/src/cache.rs",
    "vendor/hickory-resolver/src/caching_client.rs",
    "vendor/hickory-resolver/src/connection_provider.rs",
    "vendor/hickory-resolver/src/lib.rs",
    "vendor/hickory-resolver/src/name_server.rs",
    "vendor/hickory-resolver/src/name_server_pool.rs",
    "vendor/hickory-resolver/src/recursor/error.rs",
    "vendor/hickory-resolver/src/recursor/handle.rs",
    "vendor/hickory-resolver/src/recursor/mod.rs",
    "vendor/hickory-resolver/src/resolver.rs",
    "vendor/hickory-proto/src/dnssec/mod.rs",
    "vendor/hickory-proto/src/dnssec/mtl.rs",
    "tools/reference/capture_q046_candidate_resource.sh",
    # The Rust observer embeds the fixture and records its SHA-256.
    "evidence/material-improvements/original-resource-input.json",
)

# Replay checks the retained pair against the current comparison rules and
# reference reports. Require exact HEAD bytes even when reusing older captures.
REPLAY_PATHS = (
    "tools/reference/committed_sources.py",
    "tools/reference/compare_original_resource_reporting.py",
    "tools/reference/compare_policy_lists.py",
    "tools/reference/compare_q046_resource_reporting.py",
    "tools/reference/q046_source_scope.py",
    "tools/reference/rust_source_projection.py",
    "tools/reference/verify_q046_current.py",
    "evidence/material-improvements/original-resource-reporting/observations.json",
    "evidence/material-improvements/original-resource-reporting/comparison.json",
    # The independent repeat is an immutable reference cohort too. A new Rust
    # pair must regenerate its derived comparison, but cannot rewrite its
    # original observations or comparator output.
    "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/observations.json",
    "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/comparison.json",
)
SOURCE_PATHS = CAPTURE_PATHS + REPLAY_PATHS

SCOPED_PATHS = frozenset(
    {
        "crates/tdns-resolver/src/lib.rs",
        "crates/tdnsd/src/forwarding.rs",
    }
)

# The integration capture builds these libraries and the daemon without
# cfg(test). Its own test binary and peer are observers, so never project
# their modules away. Require the reviewed top-level declarations in order,
# even if a separate, directly test-gated module is added alongside them.
INLINE_TEST_MODULES = {
    "crates/tdns-transport/src/doq_client.rs": ("tests",),
    "crates/tdns-authority/src/lib.rs": ("tests",),
    "crates/tdns-cache/src/ecs_cache.rs": ("tests",),
    "crates/tdns-cache/src/lib.rs": ("tests",),
    "crates/tdns-config/src/connection_pool.rs": ("tests",),
    "crates/tdns-policy/src/forwarding/index.rs": ("tests",),
    "crates/tdns-resolver/src/backend.rs": ("ecs_tests", "do_tests", "iterative_negative_tests"),
    "crates/tdns-resolver/src/backend/child.rs": ("tests",),
    "crates/tdns-resolver/src/backend/diagnostics.rs": ("tests",),
    "crates/tdns-resolver/src/backend/encrypted.rs": ("tests",),
    "crates/tdns-resolver/src/backend/udp.rs": ("tests",),
    "crates/tdns-resolver/src/config.rs": ("tests",),
    "crates/tdns-resolver/src/counters.rs": ("tests",),
    "crates/tdns-resolver/src/forwarder_resources.rs": ("tests",),
    "crates/tdns-resolver/src/lib.rs": ("invalid_response_cache_tests",),
    "crates/tdns-resolver/src/native_sockets.rs": ("tests",),
    "crates/tdns-transport/src/tls.rs": ("tests",),
    "crates/tdnsd/src/dns.rs": ("tests",),
    "crates/tdnsd/src/forwarding.rs": ("tests",),
    "crates/tdnsd/src/main.rs": ("tests",),
    "vendor/hickory-net/src/error.rs": ("tests",),
    "vendor/hickory-net/src/dnssec/mod.rs": ("test",),
    "vendor/hickory-net/src/tcp/tcp_client_stream.rs": ("tests",),
    "vendor/hickory-net/src/tcp/tcp_stream.rs": ("tests",),
    "vendor/hickory-net/src/udp/udp_stream.rs": ("tests",),
    "vendor/hickory-net/src/xfer/dns_multiplexer.rs": ("test",),
    "vendor/hickory-net/src/xfer/mod.rs": ("tests",),
    "vendor/hickory-resolver/src/cache.rs": ("tests",),
    "vendor/hickory-resolver/src/caching_client.rs": ("tests",),
    "vendor/hickory-resolver/src/name_server_pool.rs": ("tests",),
    "vendor/hickory-resolver/src/recursor/handle.rs": ("tests",),
    "vendor/hickory-proto/src/dnssec/mtl.rs": ("tests",),
}
EXTERNAL_TEST_MODULES = {
    "crates/tdns-resolver/src/native.rs": ("ecs_tests", "do_tests"),
    "crates/tdns-resolver/src/pool.rs": ("tests",),
    "crates/tdns-transport/src/admission.rs": ("tests",),
    "crates/tdns-transport/src/connection_pool.rs": ("tests",),
    "crates/tdns-transport/src/quic_resources.rs": ("tests",),
    "crates/tdns-transport/src/lib.rs": ("early_data",),
    "vendor/hickory-net/src/tcp/mod.rs": ("tests",),
    "vendor/hickory-net/src/udp/mod.rs": ("tests",),
    "vendor/hickory-resolver/src/lib.rs": ("tests",),
    "vendor/hickory-resolver/src/recursor/mod.rs": ("tests",),
}


@dataclass(frozen=True)
class TestBody:
    """Exact normalized Rust header and enclosing blocks, outermost first."""

    header: str
    parents: tuple[str, ...] = ()


# Keep the signatures and enclosing owners in the fingerprint. These literal
# gates and built-in test functions require the test harness. In contrast,
# cfg(any(test, feature = "tokio")) can also select production code.
_TOKIO_TESTS = TestBody('#[cfg(all(test, feature = "tokio"))] mod tests {')
_NAME_SERVER = ("impl<P: ConnectionProvider> NameServer<P> {",)
_TRANSPORT_STATE = ("impl NameServerTransportState {",)
TEST_BODIES = {
    "crates/tdns-engine/src/waiters.rs": (
        TestBody("#[test] fn s05_admission_001_client_budget_reclaims_slots_and_merges_mapped_addresses() {"),
    ),
    "crates/tdns-resolver/src/backend/child.rs": (
        TestBody("#[cfg(test)] fn keep_verified(records: &mut Vec<Record>) -> Result<(), Failure> {"),
    ),
    "crates/tdns-resolver/src/config.rs": (
        TestBody('#[cfg(feature = "dnscrypt")] #[test] fn dnscrypt_route_requires_one_pinned_endpoint() {'),
    ),
    "crates/tdns-resolver/src/pool.rs": (
        TestBody("#[cfg(test)] pub async fn lookup(&self, key: Key, ingress_deadline: Instant) "
                 "-> Result<Hit, Failure> {", ("impl Pool {",)),
    ),
    "vendor/hickory-resolver/src/resolver.rs": (
        TestBody('#[cfg(all(test, feature = "tokio"))] pub(crate) mod testing {'),
        TestBody('#[cfg(test)] #[cfg(feature = "tokio")] '
                 '#[allow(clippy::extra_unused_type_parameters)] mod tests {'),
    ),
    "crates/tdns-transport/src/connection_pool/exclusive.rs": (
        TestBody("#[cfg(test)] pub(crate) fn idle_count(&self) -> usize {",
                 ("impl<K: Eq + Send + 'static, C: Send + 'static> ExclusivePool<K, C> {",)),
    ),
    "vendor/hickory-net/src/udp/udp_client_stream.rs": (_TOKIO_TESTS,),
    "vendor/hickory-net/src/xfer/dns_exchange.rs": (_TOKIO_TESTS,),
    "vendor/hickory-net/src/xfer/retry_dns_handle.rs": (
        TestBody('#[cfg(all(test, feature = "tokio"))] mod test {'),
    ),
    "vendor/hickory-resolver/src/cache.rs": (
        TestBody("#[cfg(test)] {", (
            "impl ResponseCache {",
            '#[cfg(feature = "metrics")] pub(crate) fn entry_count(&self) -> u64 {',
        )),
    ),
    "vendor/hickory-resolver/src/connection_provider.rs": (
        TestBody('#[cfg(all( test, feature = "tokio", '
                 'any(feature = "webpki-roots", feature = "rustls-platform-verifier"), '
                 'any( feature = "__tls", feature = "__https", feature = "__quic", '
                 'feature = "__h3" ) ))] mod tests {'),
    ),
    "vendor/hickory-resolver/src/name_server.rs": (
        TestBody("#[cfg(test)] use tokio::time::{"),
        TestBody("#[cfg(test)] pub(crate) fn test_record_failure(&self) {", _NAME_SERVER),
        TestBody("#[cfg(test)] #[allow(dead_code)] pub(crate) fn is_connected(&self) -> bool {",
                 _NAME_SERVER),
        TestBody('#[cfg(all(test, feature = "tokio"))] fn as_duration(&self) -> Duration {',
                 ("impl DecayingSrtt {",)),
        _TOKIO_TESTS,
        TestBody('#[cfg(all(test, feature = "__tls"))] mod opportunistic_enc_tests {'),
        TestBody('#[cfg(all(test, feature = "metrics"))] mod resolver_metrics_tests {'),
        TestBody('#[cfg(all(test, any(feature = "metrics", feature = "__tls")))] mod reconnect_tests {'),
        TestBody('#[cfg(all(test, any(feature = "metrics", feature = "__tls")))] mod mock_provider {'),
    ),
    "vendor/hickory-resolver/src/name_server_pool.rs": (
        TestBody('#[cfg(all(test, feature = "__tls"))] pub(crate) fn set_last_response('
                 '&mut self, ip: IpAddr, protocol: Protocol, when: SystemTime) {', _TRANSPORT_STATE),
        TestBody('#[cfg(all(test, feature = "__tls"))] pub(crate) fn set_failure_time('
                 '&mut self, ip: IpAddr, protocol: Protocol, when: SystemTime) {', _TRANSPORT_STATE),
    ),
}


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=root,
        text=True,
        capture_output=True,
        check=check,
    )


def _exclude_regions(path: str, source: str) -> str:
    projected: list[str] = []
    excluded_tag: str | None = None
    found: dict[str, int] = {}
    for line in source.splitlines(keepends=True):
        stripped = line.strip()
        begin = stripped.removeprefix("// Q046-SCOPE-EXCLUDE-BEGIN ")
        end = stripped.removeprefix("// Q046-SCOPE-EXCLUDE-END ")
        is_begin = begin != stripped
        is_end = end != stripped
        if is_begin:
            if excluded_tag is not None or not begin:
                raise SourceScopeError(f"malformed Q046 exclusion marker in {path}")
            excluded_tag = begin
            found[begin] = found.get(begin, 0) + 1
            continue
        if is_end:
            if excluded_tag != end or not end:
                raise SourceScopeError(f"unmatched Q046 exclusion marker in {path}")
            excluded_tag = None
            continue
        if excluded_tag is None:
            projected.append(line)

    if excluded_tag is not None:
        raise SourceScopeError(f"unterminated Q046 exclusion marker in {path}")

    expected = {
        "crates/tdns-resolver/src/lib.rs": {"multi-target-mask-cap": 5},
        "crates/tdnsd/src/forwarding.rs": {
            "multi-target-config-cap": 2,
            "error-only-config-rejection": 1,
        },
    }[path]
    if found != expected:
        raise SourceScopeError(
            f"Q046 exclusions changed in {path}: expected {expected}, found {found}"
        )
    return "".join(projected)


_CLOSE = {"(": ")", "[": "]", "{": "}"}
_INLINE_TEST_MODULE = re.compile(
    r'#\[cfg\(test\)\]\s*'
    r'(?:#\[cfg\(feature = "tokio"\)\]\s*)?'
    r'mod\s+([a-zA-Z_][a-zA-Z_0-9]*)\s*\{'
)
_EXTERNAL_TEST_MODULE = re.compile(
    r'#\[cfg\(test\)\]\s*'
    r'(?:#\[allow\(clippy::print_stdout\)\]\s*)?'
    r'(?:#\[path\s*=\s*"[a-zA-Z_0-9./-]+\.rs"\]\s*)?'
    r'mod\s+([a-zA-Z_][a-zA-Z_0-9]*)\s*;'
)
_STANDALONE_TEST = re.compile(
    r'(?:#\[cfg\(test\)\]\s*)?#\[test\]\s*fn\s+([a-zA-Z_][a-zA-Z_0-9]*)\(\)\s*\{'
)
# A procedural test attribute alone does not establish a test-only item.
# Require cfg(test) first and only recognize private, zero-argument helpers.
_GATED_TEST_FN = re.compile(
    r'#\[cfg\(test\)\]\s*(?:(?:#\[tokio::test\]\s*)?async\s+)?'
    r'fn\s+([a-zA-Z_]\w*)\(\)\s*(?:->\s*[a-zA-Z_]\w*\s*)?\{'
)
# A single private import with its own gate. Keep aliases, groups and globs.
_GATED_TEST_IMPORT = re.compile(
    r'#\[cfg\(test\)\]\s*use\s+(?:[a-zA-Z_]\w*::)+([a-zA-Z_]\w*)\s*;'
)
_IMPORT_NAMES = re.compile(r"\s*[a-zA-Z_]\w*(?:\s*,\s*[a-zA-Z_]\w*)*\s*,?\s*\}\s*;")


# The explicit forwarder can retain at most four entries in this observer.
# Pin the complete projected MI-028 implementation at its original threshold
# so changes to admission, promotion, lookup or removal disable equivalence.
_SCOPED_CACHE = "crates/tdns-cache/src/lib.rs"
_INDEX_THRESHOLD = re.compile(rb"const ECS_SCOPE_INDEX_THRESHOLD: usize = ([1-9][0-9]{0,8});")
# Keep this historical exception tied to its reviewed owner and recipe.
# Fresh captures bind new cache implementations through their actual inputs.
_HYBRID_CACHE_SHA256 = "59b045acd008e4bb163f6a844dbc1c3b3cd49348a720db74e4f71806de7982e4"

_NATIVE_POOL = "crates/tdns-resolver/src/pool.rs"
# Pin the projected bb7b3d53 pool with its original failure cap. Both
# State::remember_failure and ResourceMonitor::snapshot clamp four entries.
_FAILURE_CAP = re.compile(rb"(?<=\.entries\.clamp\(1, )[1-9][0-9]{0,8}(?=\))")
_NATIVE_POOL_SHA256 = "33688fcf1b73d5028f985100b9910359516262fbd51c62335ce00a989d100030"
_OBSERVER = "crates/tdnsd/tests/q046_resource_comparison.rs"
_NATIVE_LIMITS = b'"limits": {"workers": 1, "queue": 50, "waiters": 16, "entries": 4, "cache_bytes": 8192,'
_MAKE_ROOM = "fn make_room(&mut self, charge: usize, limits: Limits) {"
_SCAN_START = re.compile(r" let mut candidates = 0\.\.([1-9][0-9]{0,8});")
_SCAN_CLAMP = (
    " while self.cache.len() >= limits.entries || self.bytes > limits.cache_bytes - charge {"
    " let mut victim = 0; let now = Instant::now();"
    " if self.ordered_from > 0 && !candidates.is_empty() {"
    " candidates.end = candidates.end.min(self.order.len());"
)


def _native_scan_bound(source: str, opening: int, stack: list[tuple[int, str]]) -> re.Match | None:
    # State::make_room clamps the scan to the actual order length. For this
    # four-entry schedule every bound >= 4 covers the same entries.
    if len(stack) != 1 or not source.endswith("impl State {", 0, stack[0][0] + 1):
        return None
    if not source.endswith(_MAKE_ROOM, 0, opening + 1):
        return None
    scan = _SCAN_START.match(source, opening + 1)
    if scan and int(scan[1]) >= 4 and source.startswith(_SCAN_CLAMP, scan.end()):
        return scan
    return None


_MAIN = "crates/tdnsd/src/main.rs"
_DNSSEC = "vendor/hickory-net/src/dnssec/mod.rs"
_VALIDATOR = "impl<H: DnsHandle> DnssecDnsHandle<H> {"

# Only the daemon run path and non-validating Resolver/Recursor are selected
# by the frozen observer. Keep constructors, cache implementations and snapshots.
_INACTIVE_FUNCTIONS = {
    _MAIN: {"authority_command": None},
    _DNSSEC: {
        "verify_response": _VALIDATOR,
        "verify_rrsets": _VALIDATOR,
        "verify_dnskey_rrset": _VALIDATOR,
        "find_ds_records": _VALIDATOR,
        "fetch_ds_records": _VALIDATOR,
        "verify_default_rrset": _VALIDATOR,
        "verify_rrsig_with_keys": None,
        "verify_dnskey": None,
        "verify_rrset_with_dnskey": None,
        "authenticated_ds_alias": None,
        "negative_alias_target": None,
        "verify_nsec": None,
        "no_closer_matches": None,
        "find_nsec_covering_record": None,
    },
}
_PRIVATE_FN = re.compile(r"""\bfn (\w+)(?:<'a>)?\([^;{}"]*\)(?: -> [^;{}"]+)? \{""")
# Local declarations can have effects outside their enclosing function.
_NONLOCAL_ITEM = re.compile(r"#\s*!?\s*\[|\b(?:impl|static|extern|mod|macro_rules|include)\b")
_MACRO_CALL = re.compile(r"\b(\w+(?:\s*::\s*\w+)*)\s*!\s*[({\[]")
_LOCAL_MACROS = {
    "debug", "error", "format", "matches", "panic", "println", "trace", "unreachable", "vec", "warn",
}


def _project_runtime_items(path: str, source: str, four_entry_cache: bool, unsigned: bool) -> str:
    """Keep reviewed headers and the code around the native scan bound."""
    expected = EXTERNAL_TEST_MODULES.get(path, INLINE_TEST_MODULES.get(path, ()))
    bodies = TEST_BODIES.get(path, ())
    inactive = _INACTIVE_FUNCTIONS.get(path, {}) if unsigned else {}
    openings = {}
    if inactive:
        openings = {m.end() - 1: m[1] for m in _PRIVATE_FN.finditer(source) if m[1] in inactive}
    observed: set[str] = set()
    inactive_start = None
    body_index = 0
    parts: list[str] = []
    found: list[str] = []
    seen: set[str] = set()
    stack: list[tuple[int, str]] = []
    omit_depth: int | None = None
    omit_braces = False
    removed_item = False
    start = header_end = 0
    for pos, symbol in rust_symbols(path, source):
        if pos < header_end:
            continue
        if symbol == "#":
            if omit_depth is not None:
                continue
            # A matching attribute inside a macro argument is arbitrary input.
            body = next((item for item in bodies if source.startswith(item.header, pos)), None)
            if not stack and body is None and (
                item := _INLINE_TEST_MODULE.match(source, pos)
                or _EXTERNAL_TEST_MODULE.match(source, pos)
                or _STANDALONE_TEST.match(source, pos)
                or _GATED_TEST_FN.match(source, pos)
                or _GATED_TEST_IMPORT.match(source, pos)
            ):
                name = item[1]
                declaration = item[0].endswith(";")
                required = item.re in (_INLINE_TEST_MODULE, _EXTERNAL_TEST_MODULE) and name in expected
                if required:
                    if declaration != (path in EXTERNAL_TEST_MODULES):
                        raise SourceScopeError(f"Q046 test module changed form in {path}: {name}")
                    found.append(name)
                elif pos and not source.endswith((";", "}", "; ", "} "), 0, pos):
                    # In particular, never strip an item after an outer
                    # attribute: doing so could transfer it to a runtime item.
                    continue
                if name in seen:
                    raise SourceScopeError(f"duplicate test item in {path}: {name}")
                seen.add(name)
                header_end = item.end()
                if declaration or not required:
                    removed_item = True
                if declaration:
                    parts.append(source[start:pos])
                    start = header_end
                    continue
                omit_braces = not required
            else:
                if body is None:
                    continue
                if body_index == len(bodies) or body != bodies[body_index]:
                    raise SourceScopeError(f"duplicate or reordered test item in {path}: {body.header}")
                if len(stack) != len(body.parents) or any(
                    not source.endswith(parent, 0, opening + 1)
                    for parent, (opening, _) in zip(body.parents, stack, strict=True)
                ):
                    raise SourceScopeError(f"unexpected test item context in {path}: {body.header}")
                body_index += 1
                header_end = pos + len(body.header)
                if body.header.endswith("::{") and not _IMPORT_NAMES.match(source, header_end):
                    raise SourceScopeError(f"malformed test import in {path}")
            parts.append(source[start:pos if omit_braces else header_end])
            omit_depth = len(stack)
            stack.append((header_end - 1, "}"))
        elif symbol in _CLOSE:
            # A test module can have helpers with the same names.
            if (name := openings.get(pos)) and (omit_depth is None or inactive_start is not None):
                parent = inactive[name]
                in_context = not stack if parent is None else (
                    len(stack) == 1 and source.endswith(parent, 0, stack[0][0] + 1)
                )
                if not in_context or name in observed or omit_depth is not None:
                    raise SourceScopeError(f"duplicate or misplaced Q046 function in {path}: {name}")
                observed.add(name)
                parts.append(source[start:pos + 1])
                inactive_start = pos + 1
                omit_depth = len(stack)
            if four_entry_cache and symbol == "{" and (scan := _native_scan_bound(source, pos, stack)):
                parts.append(source[start:scan.start(1)] + "4")
                start = scan.end(1)
            stack.append((pos, _CLOSE[symbol]))
        elif not stack or stack.pop()[1] != symbol:
            raise SourceScopeError(f"unbalanced Rust delimiters in {path}")
        elif omit_depth == len(stack):
            start = pos + 1 if omit_braces else pos
            if inactive_start is not None and (
                _NONLOCAL_ITEM.search(source, inactive_start, pos)
                or set(_MACRO_CALL.findall(source, inactive_start, pos)) - _LOCAL_MACROS
            ):
                start = inactive_start
            inactive_start = None
            omit_depth = None
            omit_braces = False

    if stack:
        raise SourceScopeError(f"unterminated Rust item in {path}")
    if missing := inactive.keys() - observed:
        raise SourceScopeError(f"missing Q046 function in {path}: {sorted(missing)}")
    if body_index != len(bodies):
        raise SourceScopeError(f"missing test item in {path}: {bodies[body_index].header}")
    if tuple(found) != expected:
        raise SourceScopeError(
            f"Q046 #[cfg(test)] modules changed in {path}: expected {expected}, found {found}"
        )
    parts.append(source[start:])
    projected = "".join(parts)
    # Removing a whole item can leave a gap on each side of its former
    # location. Fold the join without rewriting spaces inside literals.
    if removed_item:
        return normalize_rust(path, projected)
    return projected


# The 4bd0c3b0 capture builds tdnsd with its default features. Keep the
# projection off for any unreviewed manifest or capture script.
_DEFAULT_DAEMON = {
    "crates/tdnsd/Cargo.toml": frozenset({
        "4bd1771329a49a02cae827e98578bfffbf5283e13ddbe3120178375e7b1bc040",
    }),
    "tools/reference/capture_q046_candidate_resource.sh": frozenset({
        "53c77913a26c14dc5d7129fa44434c7a3f6ae725d1e037bd7fd5edf62c86a297",
        "ed392f9bc878202dbcdf81e1b9cb1bc4da6ef71c065eed7225dbca0e64baa8f8",
    }),
}
_DNS = "crates/tdnsd/src/dns.rs"
# Raw dab34453 dispatch, configuration and validator inputs at capture.
# The ordinary comparison still checks their current projections separately.
_UNSIGNED_ROUTES = {
    _MAIN: "7d8cb337a0a3506bd2d8092d507e75df42ac46dbfe73a6e1680e1a4108ed6f77",
    _DNS: "4c505db20f4a7470bdce0925a41d25a3d1fa4dd9af251c916ca0219d9a0156c0",
    "crates/tdnsd/src/forwarding.rs": "e4164886071163a628cc3577a17f31395463f403e3baee54652c4ceaab2f77cd",
    "crates/tdns-config/src/forwarding.rs": "daab17e01d4b23a84fab7333d2f19e3ba5276faf4fc77f86c330c7c0925710a6",
    "crates/tdns-policy/src/forwarding/config.rs": "0a745dfe0f54500fa2325cddbac6ab7372a02ec79eb53e5e207c5e03354973ff",
    "crates/tdns-resolver/src/lib.rs": "b11fa4c518453d4394a0a4a294f9ce887b4397180d060af8b34369ed59c6aa7a",
    "crates/tdns-resolver/src/config.rs": "58f0019923d0c9734c15a1d34262e6b973fd8ae0d742739b3cec9e77c95542e2",
    "crates/tdns-resolver/src/native.rs": "9b1e9a6f0bdf29862b9b2e535218f602d96917471dcb27905d97009acf98f4a1",
    "crates/tdns-resolver/src/pool.rs": "5dbc03ae31a8ac1e8a7c815b93661769f7a7f1a3e9811119d0c767f75484a0ec",
    "crates/tdns-resolver/src/backend.rs": "272671ecef4e39730c1a69798bc10aa682f4111c52917c1e2baf89fc5a59f196",
    "vendor/hickory-resolver/src/recursor/mod.rs": "a9824fcccb661ba6ea4e4a3be877e6d3f636c23282fbc8db4d6ad7236c40593b",
    "vendor/hickory-resolver/src/resolver.rs": "68352f7b12fc6174afdd362973f1d61dd3b176a8db245f5237368da5d7192808",
    _DNSSEC: "4c39cc1ab7f86705171fbdece1543be49f075cdc25090b76b8b6ad82514d4fb0",
}
_DNSCRYPT = '#[cfg(feature = "dnscrypt")] '
_FUNCTION = re.compile(r'(?:pub(?:\(crate\))? )?(?:async )?fn \w+\([^;{}"]*\)(?: -> [^;{}"]+)? \{')
_BINDING = re.compile(r'let (?:mut )?\w+ = [\w.:?(), &]+;')
_RUN = "async fn run(config: Args) -> io::Result<()> {"
_REPORT = "if config.resource_report {"
_RUN_CONTEXTS = {
    "setup": (_RUN,),
    "shutdown": (_RUN, _REPORT),
    "running": (_RUN, "let first = loop {", "tokio::select! {", "_ = transport_stats.recv() => {", _REPORT),
}

# SHA-256 of the normalized 4bd0c3b0 observer. Daemon::sample discards this
# diagnostic. Keep the default implementation and its two call sites coupled.
_SAMPLE_OBSERVER = "10ea14df379fffa6e6542942fb5170414dceb68f1083a555712db79c69f10817"
_DISABLED_CALL = '#[cfg(not(feature = "dnscrypt"))] let _ = write_dnscrypt_resource_report(&mut stderr, None); '
_DISABLED_HELPER = (
    '#[cfg(not(feature = "dnscrypt"))] fn write_dnscrypt_resource_report('
    ' out: &mut impl io::Write, _monitor: Option<&()>, ) -> io::Result<()> {'
    ' writeln!( out, "dnscrypt_state_ownership unavailable=true reason=feature_disabled" ) }'
)
_FORWARDER = "let forwarder = current_forwarder_monitor(&forwarder_resources); "
_RUNNING = (
    'let _ = write_resource_report(&mut stderr, ingress_limits, &clients,'
    ' resources.as_ref(), forwarder.as_ref(), "running"); }'
)
_SHUTDOWN = (
    'let _ = write_resource_report( &mut stderr, ingress_limits, &clients,'
    ' resources.as_ref(), forwarder.as_ref(), "shutdown", ); }'
)
_LOCK = "let mut stderr = io::stderr().lock(); "


def _run_context(source: str, stack: list[int]) -> str | None:
    for name, headers in _RUN_CONTEXTS.items():
        if len(stack) == len(headers) and all(
            source.endswith(header, 0, opening + 1)
            for header, opening in zip(headers, stack, strict=True)
        ):
            return name
    return None


def _project_default_daemon(path: str, source: str, observer: bytes) -> str:
    """Omit direct disabled functions and simple bindings in reviewed contexts."""
    # _project_runtime_items has already checked delimiter balance. Only open
    # a gap at an item boundary, never between another attribute and its item.
    stack: list[int] = []
    parts: list[str] = []
    diagnostic = []
    start = 0
    omit_depth = None
    for pos, symbol in rust_symbols(path, source):
        if symbol in _CLOSE:
            stack.append(pos)
        elif symbol != "#":
            stack.pop()
            if symbol == "}" and omit_depth == len(stack):
                start = pos + 1
                omit_depth = None
        elif omit_depth is None and (not pos or source.endswith((";", "{", "}", "; ", "{ ", "} "), 0, pos)):
            context = _run_context(source, stack) if path == _MAIN else None
            if not stack and source.startswith(_DISABLED_HELPER, pos):
                diagnostic.append("helper")
            elif context and source.startswith(_DISABLED_CALL, pos):
                diagnostic.append(context)
            if not source.startswith(_DNSCRYPT, pos):
                continue
            item = pos + len(_DNSCRYPT)
            listener = path == _DNS and len(stack) == 1 and source.endswith("impl Listener {", 0, stack[0] + 1)
            if (not stack or listener) and _FUNCTION.match(source, item):
                parts.append(source[start:pos])
                omit_depth = len(stack)
            elif context and (binding := _BINDING.match(source, item)):
                parts.append(source[start:pos])
                start = binding.end()
    parts.append(source[start:])
    source = normalize_rust(path, "".join(parts))
    running = _FORWARDER + _DISABLED_CALL + _RUNNING
    shutdown = _FORWARDER + _LOCK + _DISABLED_CALL + _SHUTDOWN
    if (path == _MAIN and diagnostic == ["running", "shutdown", "helper"]
            and hashlib.sha256(observer).hexdigest() == _SAMPLE_OBSERVER
            and source.count("write_dnscrypt_resource_report") == 3
            and running in source and shutdown in source):
        source = source.replace(running, _FORWARDER + _RUNNING)
        original = _SHUTDOWN.replace("&mut stderr", "&mut io::stderr().lock()")
        source = source.replace(shutdown, _FORWARDER + original)
        source = normalize_rust(path, source.replace(_DISABLED_HELPER, ""))
    return source


def project_source(
    path: str, content: bytes, *, observer: bytes = b"", default_daemon: bool = False,
    unsigned: bool = False,
) -> bytes:
    """Keep non-Rust inputs byte-exact and compare Rust outside comments."""
    if not path.endswith(".rs"):
        return content
    try:
        source = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SourceScopeError(f"{path} is not UTF-8") from error
    if path in SCOPED_PATHS:
        source = _exclude_regions(path, source)
    source = normalize_rust(path, source)
    if path in INLINE_TEST_MODULES or path in EXTERNAL_TEST_MODULES or path in TEST_BODIES or (
        "/src/" in path and ("#[cfg(test)]" in source or "#[test]" in source)
    ):
        four_entry_cache = (
            path == _NATIVE_POOL and observer.count(b'"entries":') == 1 and _NATIVE_LIMITS in observer
        )
        source = _project_runtime_items(path, source, four_entry_cache, unsigned)
        if default_daemon and path in (_MAIN, _DNS):
            source = _project_default_daemon(path, source, observer)
    projected = source.encode("utf-8")
    if (path == _NATIVE_POOL and default_daemon
            and hashlib.sha256(observer).hexdigest() == _SAMPLE_OBSERVER):
        caps = _FAILURE_CAP.findall(projected)
        if len(caps) == 2 and caps[0] == caps[1] and int(caps[0]) >= 4:
            reviewed = _FAILURE_CAP.sub(b"1024", projected)
            if hashlib.sha256(reviewed).hexdigest() == _NATIVE_POOL_SHA256:
                return reviewed
    if (path == _SCOPED_CACHE and default_daemon
            and hashlib.sha256(observer).hexdigest() == _SAMPLE_OBSERVER
            and (threshold := _INDEX_THRESHOLD.search(projected)) and int(threshold[1]) > 4):
        reviewed = projected[:threshold.start(1)] + b"16" + projected[threshold.end(1):]
        if hashlib.sha256(reviewed).hexdigest() == _HYBRID_CACHE_SHA256:
            return reviewed
    return projected


def _working_file(root: Path, path: str) -> bytes:
    full_path = root / path
    if full_path.is_symlink() or not full_path.is_file():
        raise SourceScopeError(f"Q046 source input is missing or overridden: {path}")
    return full_path.read_bytes()


def check_source_freshness(
    root: Path = ROOT,
    source_commit: str = "HEAD",
    *,
    paths: tuple[str, ...] = SOURCE_PATHS,
    expected_head: str | None = None,
) -> None:
    """Bind observations to the capture and all checked inputs to committed HEAD."""
    head = _git(root, "rev-parse", "--verify", "HEAD").stdout.strip()
    if expected_head and head != expected_head:
        raise SourceScopeError("repository HEAD changed while collecting Q046 evidence")
    if source_commit == "HEAD":
        source_commit = head
    if source_commit != head and _git(
        root, "merge-base", "--is-ancestor", source_commit, head, check=False
    ).returncode != 0:
        raise SourceScopeError("Q046 candidate source commit is not an ancestor of HEAD")

    tracked = _git(root, "ls-files", "--error-unmatch", "--", *paths, check=False)
    if tracked.returncode != 0:
        missing = [line for line in tracked.stderr.splitlines() if line]
        raise SourceScopeError(f"Q046 source scope contains untracked paths: {', '.join(missing)}")

    try:
        committed = dict(source_blobs(root, head, paths))
        capture_paths = tuple(path for path in paths if path not in REPLAY_PATHS)
        captured = committed.copy()
        if source_commit != head and capture_paths:
            # Compare immutable trees, never the index or worktree. Unchanged
            # inputs already have their exact bytes in the HEAD batch.
            diff = _git(root, "--literal-pathspecs", "diff-tree", "-r", "-z", "--name-only",
                        "--no-commit-id", "--no-renames", source_commit, head, "--", *capture_paths)
            changed = set(diff.stdout.split("\0"))
            historical = tuple(path for path in capture_paths if path in changed)
            if historical:
                captured.update(source_blobs(root, source_commit, historical))
    except ValueError as error:
        raise SourceScopeError(str(error)) from error

    @cache
    def profile() -> tuple[bytes, bool, bool]:
        observer = project_source(_OBSERVER, committed.get(_OBSERVER, b""))
        default_daemon = all(
            hashlib.sha256(committed.get(path, b"")).hexdigest() in digests
            for path, digests in _DEFAULT_DAEMON.items()
        )
        unsigned = (
            default_daemon and hashlib.sha256(observer).hexdigest() == _SAMPLE_OBSERVER
            and all(hashlib.sha256(captured.get(path, b"")).hexdigest() == digest
                    for path, digest in _UNSIGNED_ROUTES.items())
        )
        return observer, default_daemon, unsigned

    def project(path: str, content: bytes) -> bytes:
        if path == _OBSERVER and content == committed[path]:
            return profile()[0]
        if path not in (_MAIN, _DNS, _DNSSEC, _NATIVE_POOL, _SCOPED_CACHE):
            return project_source(path, content)
        observer, default_daemon, unsigned = profile()
        return project_source(path, content, observer=observer, default_daemon=default_daemon,
                              unsigned=unsigned)

    for path in paths:
        working = _working_file(root, path)
        if path in REPLAY_PATHS:
            if working != committed[path]:
                raise SourceScopeError(f"Q046 replay input differs from HEAD: {path}")
            continue
        # Identical bytes already prove equivalence. Parse only when an edit
        # needs a scoped comparison, sharing the HEAD projection across both.
        if captured[path] == committed[path] == working:
            continue
        expected = project(path, committed[path])
        if captured[path] != committed[path] and project(path, captured[path]) != expected:
            raise SourceScopeError(f"Q046 runtime or observer input changed after capture: {path}")
        if working != committed[path] and project(path, working) != expected:
            raise SourceScopeError(f"Q046 runtime or observer input has relevant worktree edits: {path}")

    ignored = _git(
        root,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "--",
        ".cargo",
    ).stdout.strip()
    if ignored:
        raise SourceScopeError("Q046 runtime has a private Cargo configuration override")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", default="HEAD")
    parser.add_argument("--expected-head")
    args = parser.parse_args()
    try:
        check_source_freshness(ROOT, args.source_commit, expected_head=args.expected_head)
    except (OSError, SourceScopeError, subprocess.CalledProcessError) as error:
        print(f"Q046 source scope: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
