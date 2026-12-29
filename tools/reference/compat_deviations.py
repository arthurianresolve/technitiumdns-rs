"""Check that intentional compatibility differences have traceable work items.

This is a completeness check. It cannot approve a difference or prove that a
linked Rust test exercises the stated behavior.
"""

import csv
from pathlib import Path
import re


COLUMNS = [
    'id', 'case_id', 'field', 'pinned_reference', 'intended_rust',
    'reason', 'evidence', 'implementation', 'regression', 'review_status',
]
REQUIRED_S05 = frozenset({
    'S05-ECS-LONGEST', 'S05-ECS-EXPIRED', 'S05-ECS-EXACT',
    'S05-CNAME-NEGATIVE-SOA-TTL',
    'S05-ECS-CAP-REPLY', 'S05-ECS-V6-CAP-REPLY',
    'S05-ECS-ZERO-UPSTREAM', 'S05-ECS-ZERO-WARM',
    'S05-NATIVE-ECS-PRIVATE-WARM', 'S05-NATIVE-ECS-INFER-SPECIAL',
    'S05-NATIVE-ECS-CAP0', 'S05-NATIVE-ECS-EXPLICIT-0NET',
    'S05-ECS-VIEW', 'S05-SHARE-STRICT', 'S05-UDP-STALE-ID',
    'S05-VIEW-ATOMIC', 'S05-PEER-BROADCAST', 'S05-DOT-TRUST',
    'S05-NEG-ADMISSION', 'S05-POS-EDE-ADMISSION', 'S05-STALE-REFERRAL',
    'S05-VAL-SIG-PROOF', 'S05-DS-CUT-EDE-GENERIC',
})
REQUIRED_S03 = frozenset({
    'S03-SOA-RDLENGTH', 'S03-PROXY-V1-UDP', 'S03-DOH-NO-STORE',
    'S03-UDP-LINK-LOCAL',
})
REQUIRED_S04 = frozenset({
    'S04-FEED-STATUS', 'S04-FEED-CONFIG-GENERATION', 'S04-LAST-VALID',
    'S04-COLD-RETRY', 'S04-REPORT-SOURCE', 'S04-POLICY-RA',
    'S04-POLICY-FALLTHROUGH', 'S04-REGEX-REVISION', 'S04-FORWARD-LOOP',
})
REQUIRED_DEVIATIONS = REQUIRED_S03 | REQUIRED_S04 | REQUIRED_S05


def check(root: Path, register: Path | None = None, required: frozenset[str] = REQUIRED_DEVIATIONS) -> int:
    root = root.resolve()
    register = register or root / 'technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv'
    with register.open(newline='') as source:
        reader = csv.DictReader(source, delimiter='\t')
        if reader.fieldnames != COLUMNS:
            raise ValueError('compatibility deviation register schema changed')
        rows = list(reader)
    if not rows or any(None in row or None in row.values() for row in rows):
        raise ValueError('compatibility deviation row is missing or has extra columns')
    ids = [row['id'] for row in rows]
    if any(not identifier for identifier in ids) or len(set(ids)) != len(ids):
        raise ValueError('missing or duplicate compatibility deviation ID')
    if missing := required.difference(ids):
        raise ValueError(f"missing compatibility deviations: {', '.join(sorted(missing))}")
    for row in rows:
        identifier = row['id']
        if any(not row[field].strip() for field in COLUMNS):
            raise ValueError(f'incomplete compatibility deviation: {identifier}')
        # Bare artifact lists belong in the path columns so their files are
        # checked. A misplaced list can otherwise silently bypass traceability.
        for field in ('pinned_reference', 'intended_rust', 'reason', 'review_status'):
            for item in row[field].split(';'):
                if re.fullmatch(r'(?:evidence|crates|tools|technitiumdns-rs|vendor)/\S+\.[A-Za-z0-9]+',
                                item.strip()):
                    raise ValueError(f'unvalidated artifact path in {field}: {identifier}: {item}')
        for field in ('evidence', 'implementation', 'regression'):
            paths = [item.strip() for item in row[field].split(';')]
            if not paths or any(not item for item in paths):
                raise ValueError(f'missing compatibility deviation {field}: {identifier}')
            for item in paths:
                path = Path(item)
                target = (root / path).resolve()
                if path.is_absolute() or not target.is_relative_to(root) or not target.is_file():
                    raise ValueError(f'missing compatibility deviation {field}: {identifier}: {item}')
                if field == 'implementation' and (
                    path.suffix != '.rs'
                    or (path.parts[0] != 'crates' and path.parts[:2] not in {
                        ('vendor', 'hickory-net'), ('vendor', 'hickory-proto'),
                        ('vendor', 'hickory-resolver'),
                    })
                ):
                    raise ValueError(f'non-Rust compatibility deviation implementation: {identifier}: {item}')
            if field == 'regression' and not any(
                Path(item).parts[0] == 'crates' and Path(item).suffix == '.rs'
                for item in paths
            ):
                raise ValueError(f'missing Rust compatibility deviation regression: {identifier}')
    return len(rows)


def check_adjudication(root: Path) -> int:
    register = root / 'technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv'
    with register.open(newline='') as source:
        ids = {row['id'] for row in csv.DictReader(source, delimiter='\t')}
    s05_ids = {identifier for identifier in ids if identifier.startswith('S05-')}
    review = (root / 'evidence/s05/COMPATIBILITY-ADJUDICATION.md').read_text()
    table = re.search(
        r'^\| ID \| Engineering disposition \| Remaining evidence \| Decision \|\n'
        r'\| --- \| --- \| --- \| --- \|\n((?:\|[^\n]*\n)+)', review, re.M)
    if table is None:
        raise ValueError('compatibility adjudication table missing')
    rows = re.findall(
        r'^\| (S05-[A-Z0-9-]+) \| ([^|\n]*) \| ([^|\n]*) \| ([^|\n]*) \|$',
        table[1], re.M,
    )
    seen = [identifier for identifier, *_ in rows]
    if len(seen) != len(set(seen)) or set(seen) != s05_ids:
        raise ValueError(
            'S05 compatibility adjudication IDs differ: '
            f'missing={s05_ids - set(seen)}, extra={set(seen) - s05_ids}'
        )
    if any(not cell.strip() for _, *cells in rows for cell in cells):
        raise ValueError('compatibility adjudication has an empty disposition, evidence or decision')
    return len(rows)
