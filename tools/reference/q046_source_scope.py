#!/usr/bin/env python3
"""Check only Q046 resource-owner and observer inputs for source freshness."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

from committed_sources import source_blobs


ROOT = Path(__file__).resolve().parents[2]

# Literal files are intentional: a broad crate or vendor directory would make
# an unrelated feature change reopen this resource-counter comparison.
# This module defines the comparison policy and does not produce observations.
SOURCE_PATHS = (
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
    "crates/tdns-resolver/src/pool.rs",
    "crates/tdns-transport/src/admission.rs",
    "crates/tdns-transport/src/connection_pool.rs",
    "crates/tdns-transport/src/connection_pool/exclusive.rs",
    "crates/tdns-transport/src/connection_pool/resources.rs",
    "crates/tdns-transport/src/dot_pool.rs",
    "crates/tdns-transport/src/lib.rs",
    "crates/tdns-transport/src/tls.rs",
    "crates/tdnsd/src/dns.rs",
    "crates/tdnsd/src/forwarding.rs",
    "crates/tdnsd/src/main.rs",
    "crates/tdnsd/tests/q046_resource_comparison.rs",
    "crates/tdnsd/tests/support/q046_peer.rs",
    "vendor/hickory-net/src/error.rs",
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
    "vendor/hickory-resolver/src/connection_provider.rs",
    "vendor/hickory-resolver/src/lib.rs",
    "vendor/hickory-resolver/src/name_server.rs",
    "vendor/hickory-resolver/src/name_server_pool.rs",
    "vendor/hickory-resolver/src/recursor/error.rs",
    "vendor/hickory-resolver/src/recursor/handle.rs",
    "vendor/hickory-resolver/src/recursor/mod.rs",
    "tools/reference/capture_q046_candidate_resource.sh",
    "tools/reference/committed_sources.py",
    "tools/reference/compare_original_resource_reporting.py",
    "tools/reference/compare_policy_lists.py",
    "tools/reference/compare_q046_resource_reporting.py",
    "tools/reference/verify_q046_current.py",
    "evidence/material-improvements/original-resource-input.json",
    "evidence/material-improvements/original-resource-reporting/observations.json",
    "evidence/material-improvements/original-resource-reporting/comparison.json",
)

SCOPED_PATHS = frozenset(
    {
        "crates/tdns-resolver/src/lib.rs",
        "crates/tdnsd/src/forwarding.rs",
    }
)
TEST_MODULE_PATHS = frozenset({"crates/tdns-resolver/src/backend/udp.rs"})


class SourceScopeError(ValueError):
    """The Q046 source scope is malformed or no longer current."""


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


# Consume strings and character literals before looking for comments inside
# them. A lifetime such as 'a has no closing quote and stays ordinary source.
_RUST_PART = re.compile(
    r'(?P<gap>[ \t\r\n]+|//[^\n]*)'
    r'|(?P<block>/\*)'
    r'|\b[bc]?r(?P<hashes>#*)"'
    r"""|'(?:[^'\\\n]|\\.)'"""
    r'|"(?:[^"\\]|\\.)*"'
    r'|(?P<unclosed>")',
    re.DOTALL,
)
_BLOCK_DELIMITER = re.compile(r"/\*|\*/")


def _block_end(path: str, source: str, start: int) -> int:
    depth = 1
    for delimiter in _BLOCK_DELIMITER.finditer(source, start):
        depth += 1 if delimiter[0] == "/*" else -1
        if depth == 0:
            return delimiter.end()
    raise SourceScopeError(f"unterminated Rust block comment in {path}")


_TEST_MODULE = re.compile(
    r"(?m)^[ \t]*#\[cfg\(test\)\][ \t]*\r?\n"
    r"[ \t]*mod[ \t]+tests[ \t]*\{"
)


def _rust_block_end(path: str, source: str, start: int) -> int:
    """Find a Rust block's end while ignoring braces in comments and literals."""
    depth = 0
    pos = start
    while pos < len(source):
        match = _RUST_PART.search(source, pos)
        plain_end = match.start() if match else len(source)
        for index in range(pos, plain_end):
            if source[index] == "{":
                depth += 1
            elif source[index] == "}":
                depth -= 1
                if depth == 0:
                    return index + 1
                if depth < 0:
                    raise SourceScopeError(f"unbalanced Rust block in {path}")

        if match is None:
            break
        pos = match.end()
        if match["block"]:
            pos = _block_end(path, source, pos)
        elif match["hashes"] is not None:
            terminator = '"' + match["hashes"]
            end = source.find(terminator, pos)
            if end < 0:
                raise SourceScopeError(f"unterminated Rust raw string in {path}")
            pos = end + len(terminator)
        elif match["unclosed"]:
            raise SourceScopeError(f"unterminated Rust string in {path}")

    raise SourceScopeError(f"unterminated Rust item in {path}")


def _exclude_test_module(path: str, source: str) -> str:
    """Remove one test-only module from the runtime-source projection."""
    matches = list(_TEST_MODULE.finditer(source))
    if len(matches) != 1:
        raise SourceScopeError(
            f"expected one #[cfg(test)] mod tests in {path}, found {len(matches)}"
        )
    match = matches[0]
    end = _rust_block_end(path, source, match.end() - 1)
    return source[:match.start()] + source[end:]


def project_source(path: str, content: bytes) -> bytes:
    """Keep non-Rust inputs byte-exact and compare Rust outside comments."""
    if not path.endswith(".rs"):
        return content
    try:
        source = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SourceScopeError(f"{path} is not UTF-8") from error
    if path in TEST_MODULE_PATHS:
        source = _exclude_test_module(path, source)
    if path in SCOPED_PATHS:
        source = _exclude_regions(path, source)

    parts: list[str] = []
    pos = 0
    while match := _RUST_PART.search(source, pos):
        if pos < match.start():
            parts.append(source[pos:match.start()])
        pos = match.end()
        if match["gap"] or match["block"]:
            if match["block"]:
                pos = _block_end(path, source, pos)
            # A comment separates tokens just like whitespace. Dropping it
            # entirely could make e.g. a/**/b indistinguishable from ab.
            if parts and parts[-1] != " ":
                parts.append(" ")
            continue
        if match["hashes"] is not None:
            terminator = '"' + match["hashes"]
            end = source.find(terminator, pos)
            if end < 0:
                raise SourceScopeError(f"unterminated Rust raw string in {path}")
            pos = end + len(terminator)
        if match["unclosed"]:
            raise SourceScopeError(f"unterminated Rust string in {path}")
        parts.append(source[match.start():pos])
    parts.append(source[pos:])
    return "".join(parts).rstrip(" ").encode("utf-8")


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
) -> None:
    """Require the projected Q046 owners to match capture and committed HEAD."""
    ancestor = _git(root, "merge-base", "--is-ancestor", source_commit, "HEAD", check=False)
    if ancestor.returncode != 0:
        raise SourceScopeError("Q046 candidate source commit is not an ancestor of HEAD")

    tracked = _git(root, "ls-files", "--error-unmatch", "--", *paths, check=False)
    if tracked.returncode != 0:
        missing = [line for line in tracked.stderr.splitlines() if line]
        raise SourceScopeError(f"Q046 source scope contains untracked paths: {', '.join(missing)}")

    try:
        captured = dict(source_blobs(root, source_commit, paths))
        committed = captured if source_commit == "HEAD" else dict(source_blobs(root, "HEAD", paths))
    except ValueError as error:
        raise SourceScopeError(str(error)) from error
    for path in paths:
        expected = project_source(path, committed[path])
        if captured[path] != committed[path] and project_source(path, captured[path]) != expected:
            raise SourceScopeError(f"Q046 runtime or observer input changed after capture: {path}")
        working = _working_file(root, path)
        if working != committed[path] and project_source(path, working) != expected:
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
        if args.expected_head and _git(ROOT, "rev-parse", "HEAD").stdout.strip() != args.expected_head:
            raise SourceScopeError("repository HEAD changed while collecting Q046 evidence")
        check_source_freshness(ROOT, args.source_commit)
    except (OSError, SourceScopeError, subprocess.CalledProcessError) as error:
        print(f"Q046 source scope: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
