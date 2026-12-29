"""S04-LISTS-001 read-back expectations for one independently launched refresh."""

from hashlib import sha256
import gzip
import json
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record

OLD = 'Mon, 01 Jan 2024 00:00:00 GMT'
NEW = 'Tue, 02 Jan 2024 00:00:00 GMT'
A = b'alpha.lab.example.com\n'
B = b'bravo.lab.example.com\n'
ORIGINAL = sha256(A).hexdigest()
UPDATED = sha256(B).hexdigest()

# Cache, HTTP response, body, validator, branch trace, new publication.
CASES = {
    'cold': (False, 200, A, OLD, '-F--T', True),
    'cold-304': (False, 304, b'', None, 'F----', False),
    'warm-304': (True, 304, b'', None, 'T----', False),
    'unchanged': (True, 200, A, OLD, '-FTT-', False),
    'validator': (True, 200, A, NEW, '-FTF-', True),
    'changed': (True, 200, B, OLD, '-FF-T', True),
    'empty': (True, 200, b'# no rules\n', OLD, '-FF-F', False),
    'invalid': (True, 200, b'\xff', OLD, '-FF--', False),
    'error': (True, 503, b'', None, '-----', False),
}
SPANS = [[191, 30, 191, 54], [202, 12, 202, 41], [209, 29, 209, 52], [210, 20, 210, 57], [216, 29, 216, 45]]
PAIRS = [(0, 'cold-304', 'warm-304'), (2, 'changed', 'unchanged'),
         (3, 'validator', 'unchanged'), (4, 'empty', 'changed')]


def refresh_spans(source):
    """Locate the five reviewed operands independently of LLVM and the report."""
    lines = source.read_bytes().splitlines()
    spans = []
    for expression in (b'self.published.is_some()', b'bytes.len() > self.byte_limit',
                       b'active.digest == digest', b'active.last_modified == last_modified',
                       b'!feed.is_empty()'):
        require(sum(line.count(expression) for line in lines) == 1, 'feed condition missing or ambiguous')
        number, line = next((i, line) for i, line in enumerate(lines, 1) if expression in line)
        column = line.index(expression) + 1
        spans.append([number, column, number, column + len(expression)])
    return spans


def validate_current(root, report):
    from runtime_qualification import qualify_runtime_source
    from s03_cohort import INVENTORY, ROOT

    inventory = json.loads(gzip.decompress((root / INVENTORY.relative_to(ROOT)).read_bytes()))
    build = inventory['build']
    qualify_runtime_source(build['runtime_source'], root, build['source_commit'])
    spans = refresh_spans(root / 'crates/tdns-policy/src/refresh.rs')
    _validate(root, report, build['binary_sha256'], spans)
    symbol = report['trials'][0]['cold']['occurrence']
    sites = [site for site in inventory['sites']
             if site['path'] == 'crates/tdns-policy/src/refresh.rs' and site['span'] in spans]
    require(len(sites) == len(spans) and all(
        site['span'] == span and same_record(site['compiled_occurrences'], [[symbol, index]])
        for index, (site, span) in enumerate(zip(sites, spans, strict=True))),
        'feed conditions differ from the compiled daemon inventory')


def validate(root, report):
    """Check the archived daemon against its original map and source coordinates."""
    base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
    _validate(root, report, base['binary_sha256'], SPANS)


def _validate(root, report, binary, spans):
    require(report['binary_sha256'] == binary and len(report['trials']) == 2,
            'feed daemon or trial count differs')
    for key, path in [('source', 'crates/tdns-policy/src/refresh.rs'), ('collector', 'tools/decision-coverage/s04_feed.py'),
                      ('inputs', 'tools/reference/verify_feed_decisions.py')]:
        require(report[key + '_sha256'] == sha256((root / path).read_bytes()).hexdigest(), 'feed inputs changed')
    profiles, symbols = set(), set()
    for trial in report['trials']:
        require(trial.keys() == CASES.keys(), 'feed cases differ')
        for name, (warm, code, _, _, path, published) in CASES.items():
            row = trial[name]
            before = ORIGINAL if warm else 'none'
            after = UPDATED if name == 'changed' else ORIGINAL if published else before
            expected = dict(http=code, validator=OLD if warm else None, before=before, after=after,
                            published=published, publication_present=after != 'none')
            require(same_record(row['outcome'], expected), f'{name} publication or validator differs')
            digest = row['profile_sha256']
            require(re.fullmatch('[0-9a-f]{64}', digest) and digest not in profiles, 'reused feed profile')
            profiles.add(digest)
            symbols.add(row['occurrence'])
            counts = [{'F': [0, 1], 'T': [1, 0], '-': [0, 0]}[ch] for ch in path]
            require(same_record(row['calls'], 1) and same_record(row['spans'], spans)
                    and same_record(row['counts'], counts), f'{name} refresh path differs')
        for index, left, right in PAIRS:
            require(trial[left]['counts'][index] == [0, 1] and trial[right]['counts'][index] == [1, 0],
                    'feed decision lacks a complementary outcome')
    require(len(symbols) == 1 and 'refresh_with_directory_sync' in symbols.pop(), 'mixed feed occurrences')
