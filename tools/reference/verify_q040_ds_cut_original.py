"""Verify pinned-original DS-cut comparisons against historical and current Rust captures."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from denial_corpus_cases import ROOT, sha
from denial_handoff_fixture import schedule


ORIGINAL_SHA = '5babb5f4367ac62ada268994ac56116ffc47c15c8529cefa3ea0610340afbde5'
ORIGINAL_CAPTURE = '0515bfe17e63bfa76816a4cc54600f0e984f3947'
ORIGINAL_DEFAULT = ROOT / '.reference/q040-ds-cut-original-0515bfe1/report.json.gz'
ORIGINAL_BOUND_CANDIDATE_SHA = 'cd6693dbbde3bc62561a6dbe9814b21bd68e7f7910d50fc317a800c097274bb7'
ORIGINAL_BOUND_CANDIDATE_CAPTURE = '37f77426a84d1164724bd4173804d2fe23765401'
CANDIDATES = (
    ('historical a270ccb1', ROOT / 'evidence/s05/denial-handoff/a270ccb1-report.json.gz',
     '51feb458cd35fcee74d0b689fb18770f5b8351a2e59fb1ebcaf0c776df13fbc0',
     'a270ccb18d41ae61cf79cd26b25d8a5736e419cb'),
    ('current 00567608', ROOT / 'evidence/s05/denial-handoff/00567608-report.json.gz',
     '0732ad889de19be35058cf87ee6ed77d6b935a4c2433daf96a2add8ea3ec8e37',
     '005676088431d1a6f5a022b5c4a8ae04e1c8dbeb'),
)
CASES = {
    'child-apex-no-ds': {'original_exchanges': 3, 'rust_exchanges': 4},
    'mixed-parent-child': {'original_exchanges': 7, 'rust_exchanges': 9},
}


def load_report(path: Path, expected_sha: str, label: str) -> dict:
    require(path.is_file(), f'{label} report is unavailable: {path}')
    raw = path.read_bytes()
    require(sha(raw) == expected_sha, f'{label} report digest differs')
    try:
        report = json.loads(gzip.decompress(raw))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f'{label} report is not valid deterministic gzip JSON') from error
    require(type(report) is dict, f'{label} report root is not an object')
    return report


def original_rows(report: dict) -> dict[tuple[str, str], dict]:
    require(report.get('schema') == 1 and report.get('role') == 'pinned-technitium-original',
            'pinned original report identity differs')
    require(report.get('source_commit') == ORIGINAL_CAPTURE, 'pinned original capture source differs')
    require(report.get('candidate_handoff_sha256') == ORIGINAL_BOUND_CANDIDATE_SHA and
            report.get('candidate_handoff_capture') == ORIGINAL_BOUND_CANDIDATE_CAPTURE,
            'pinned original capture provenance differs')
    require(report.get('processes') == 4 and report.get('unique_processes') == 4,
            'original process isolation differs')
    source_files = report.get('source_files')
    require(type(source_files) is dict and
            'tools/reference/capture_ds_cut_original.py' in source_files,
            'pinned capture producer is absent from source binding')
    pinned_capture_source = subprocess.check_output(
        ['git', 'show', f"{ORIGINAL_CAPTURE}:tools/reference/capture_ds_cut_original.py"],
        cwd=ROOT,
    )
    require(source_files['tools/reference/capture_ds_cut_original.py'] ==
            hashlib.sha256(pinned_capture_source).hexdigest(),
            'pinned capture producer bytes differ from the committed capture source')
    result = {}
    for order in report.get('orders', []):
        name = order.get('order')
        require(name in ('forward', 'reverse') and (name,) not in result,
                'original order is unknown or duplicated')
        for row in order.get('rows', []):
            label = row.get('label', '')
            case_id = label.removesuffix(':base')
            suffix = case_id.rsplit('/', 1)[-1]
            if suffix not in CASES:
                continue
            require(case_id == next(case['case_id'] for case in schedule()
                                    if case['case_suffix'] == suffix),
                    'original stable Q040 case ID differs')
            key = (name, suffix)
            require(key not in result, 'original case/order is duplicated')
            replies = row.get('replies', [])
            require([reply.get('phase') for reply in replies] == ['cold', 'repeat'],
                    'original cold/repeat phases differ')
            cold, repeat = replies
            for reply in replies:
                require(reply.get('rcode') == 'SERVFAIL' and reply.get('flags', 0) & 0x20 == 0,
                        'original DS-cut result or AD state differs')
                require(reply.get('ede') == [9], 'original DS-cut EDE differs')
            require(len(cold.get('peer', [])) == CASES[suffix]['original_exchanges'] and
                    len(repeat.get('peer', [])) == 0,
                    'original peer exchange count differs')
            result[key] = row
    require(set(result) == {(order, suffix) for order in ('forward', 'reverse') for suffix in CASES},
            'original DS-cut order/case coverage is incomplete')
    return result


def candidate_rows(report: dict, expected_capture: str) -> dict[tuple[str, str], dict]:
    require(report.get('schema') == 1 and report.get('role') == 'denial',
            'candidate handoff identity differs')
    require(report.get('source_commit') == expected_capture,
            'candidate handoff capture identity differs')
    result = {}
    for pass_row in report.get('passes', []):
        order = pass_row.get('order')
        require(order in ('forward', 'reverse'), 'candidate order is unknown')
        for row in pass_row.get('rows', []):
            suffix = row.get('case', '').rsplit('/', 1)[-1]
            if suffix not in CASES:
                continue
            key = (order, suffix)
            require(key not in result, 'candidate case/order is duplicated')
            replies = row.get('replies', [])
            require([reply.get('phase') for reply in replies] == ['cold', 'repeat'],
                    'candidate cold/repeat phases differ')
            cold, repeat = replies
            for reply in replies:
                require(reply.get('rcode') == 'SERVFAIL' and reply.get('flags', 0) & 0x20 == 0,
                        'candidate DS-cut result or AD state differs')
                require(reply.get('ede') == [6], 'candidate DS-cut EDE differs')
                require('local_authority' in reply and 'local_after' in reply,
                        'candidate live local-authority control is missing')
            expected = CASES[suffix]['rust_exchanges']
            require(len(cold.get('peer', [])) == expected and
                    cold.get('local_after', {}).get('upstream_exchange_attempts') == expected,
                    'candidate cold peer work differs')
            require(len(repeat.get('peer', [])) == 0 and
                    repeat.get('local_after', {}).get('upstream_exchange_attempts') == expected,
                    'candidate repeat made additional upstream work')
            require(row.get('shutdown', {}).get('cache_entries') == 0,
                    'candidate failure was charged as a successful response entry')
            result[key] = row
    require(set(result) == {(order, suffix) for order in ('forward', 'reverse') for suffix in CASES},
            'candidate DS-cut order/case coverage is incomplete')
    return result


def verify(original_path: Path = ORIGINAL_DEFAULT) -> list[tuple[str, list[tuple[str, int, int]]]]:
    original = load_report(original_path, ORIGINAL_SHA, 'pinned original')
    original_by_key = original_rows(original)
    summaries = []
    for label, candidate_path, candidate_digest, candidate_capture in CANDIDATES:
        candidate = load_report(candidate_path, candidate_digest, label)
        candidate_by_key = candidate_rows(candidate, candidate_capture)
        summary = []
        for suffix, counts in CASES.items():
            for order in ('forward', 'reverse'):
                original_row = original_by_key[(order, suffix)]
                candidate_row = candidate_by_key[(order, suffix)]
                require(original_row['label'].removesuffix(':base') == candidate_row['case'],
                        'original and candidate stable case IDs differ')
            summary.append((suffix, counts['original_exchanges'], counts['rust_exchanges']))
        summaries.append((label, summary))
    return summaries


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, default=ORIGINAL_DEFAULT,
                        help='private gzip report from the pinned original capture')
    args = parser.parse_args()
    rows = verify(args.original.resolve())
    for label, comparisons in rows:
        print(f'Q040 pinned-original comparison {label} verified; EDE original=9 Rust=6.')
        for suffix, original_count, rust_count in comparisons:
            print(f'{suffix}: cold exchanges original={original_count} Rust={rust_count}; repeats=0')
