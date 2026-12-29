"""Lex Rust comments, literals and delimiters for evidence source comparisons."""

from collections.abc import Iterator
import re


class SourceScopeError(ValueError):
    """The source cannot be projected reliably."""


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


def _part_end(path: str, source: str, match: re.Match[str]) -> int:
    """Consume the same nested comments and literal contents in both passes."""
    if match["block"]:
        return _block_end(path, source, match.end())
    if match["hashes"] is not None:
        terminator = '"' + match["hashes"]
        end = source.find(terminator, match.end())
        if end < 0:
            raise SourceScopeError(f"unterminated Rust raw string in {path}")
        return end + len(terminator)
    if match["unclosed"]:
        raise SourceScopeError(f"unterminated Rust string in {path}")
    return match.end()


_STRUCTURE = re.compile(_RUST_PART.pattern + r"|(?P<symbol>[#(){}\[\]])", re.DOTALL)


def rust_symbols(path: str, source: str) -> Iterator[tuple[int, str]]:
    """Yield delimiter and attribute offsets outside comments and literals."""
    pos = 0
    while match := _STRUCTURE.search(source, pos):
        pos = _part_end(path, source, match)
        if symbol := match["symbol"]:
            yield match.start(), symbol


def normalize_rust(path: str, source: str) -> str:
    """Fold comments and whitespace into gaps without joining adjacent tokens."""
    parts: list[str] = []
    pos = 0
    while match := _RUST_PART.search(source, pos):
        if pos < match.start():
            parts.append(source[pos:match.start()])
        pos = _part_end(path, source, match)
        if match["gap"] or match["block"]:
            # A comment separates tokens just like whitespace. Dropping it
            # entirely could make e.g. a/**/b indistinguishable from ab.
            if parts and parts[-1] != " ":
                parts.append(" ")
            continue
        parts.append(source[match.start():pos])
    parts.append(source[pos:])
    return "".join(parts).rstrip(" ")
