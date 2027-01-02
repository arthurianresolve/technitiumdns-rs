"""S04-LISTS-001 read-back expectations for one independently launched refresh."""

from hashlib import sha256
import gzip
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from runtime_source import same_runtime_source

HISTORICAL_INVENTORIES = {
    'current-refresh-b882dd79': '31dde73bddfc043ef90941f8e69c23795f6b0155c8ef02bde52114cbd38202d1',
    'current-refresh-281598fe': '30de6eb8c9fdf8fddbdc13b5259efaa80274aafa48f2159bf98f0efee56b2327',
}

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
REFRESH_SOURCE_SUFFIX = ('crates', 'tdns-policy', 'src', 'refresh.rs')


def is_refresh_source(path):
    """Match the compiled source identity across checkout roots."""
    return Path(path).parts[-len(REFRESH_SOURCE_SUFFIX):] == REFRESH_SOURCE_SUFFIX


def refresh_spans(source):
    """Locate the five reviewed operands independently of LLVM and the report."""
    lines = source.read_bytes().splitlines() if hasattr(source, 'read_bytes') else source.splitlines()
    spans = []
    for expression in (b'self.published.is_some()', b'bytes.len() > self.byte_limit',
                       b'active.digest == digest', b'active.last_modified == last_modified',
                       b'!feed.is_empty()'):
        require(sum(line.count(expression) for line in lines) == 1, 'feed condition missing or ambiguous')
        number, line = next((i, line) for i, line in enumerate(lines, 1) if expression in line)
        column = line.index(expression) + 1
        spans.append([number, column, number, column + len(expression)])
    return spans


def historical_inventory(root, binary):
    """Select only a digest-pinned inventory that names the measured daemon."""
    for folder, digest in HISTORICAL_INVENTORIES.items():
        path = root / 'evidence/s03' / folder / 'inventory.json.gz'
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == digest,
                'historical feed inventory digest differs')
        inventory = json.loads(gzip.decompress(raw))
        if inventory['build']['binary_sha256'] == binary:
            return path, inventory
    raise ValueError('no pinned S03 inventory matches the feed daemon')


def inventory_for_binary(root, binary):
    """Prefer the current cohort, then use an explicitly pinned archive."""
    from s03_cohort import INVENTORY, ROOT as PROJECT_ROOT

    current_path = root / INVENTORY.relative_to(PROJECT_ROOT)
    current = json.loads(gzip.decompress(current_path.read_bytes()))
    if current['build']['binary_sha256'] == binary:
        return current_path, current
    return historical_inventory(root, binary)


def current_source_matches(root, report):
    # First validate the report against the daemon and producer revisions it
    # names. Only then decide whether those observations still describe this
    # checkout closely enough to receive current-source credit.
    source_current = validate_current(root, report, require_current=False)
    current_hashes = {
        'source_sha256': root / 'crates/tdns-policy/src/refresh.rs',
        'collector_sha256': root / 'tools/decision-coverage/s04_feed.py',
        'inputs_sha256': root / 'tools/reference/verify_feed_decisions.py',
    }
    producer_current = all(
        report.get(field) == sha256(path.read_bytes()).hexdigest()
        for field, path in current_hashes.items())
    return source_current and producer_current


def validate_current(root, report, *, require_current=True):
    from runtime_qualification import qualify_runtime_source
    from s03_cohort import INVENTORY, ROOT as PROJECT_ROOT

    if require_current:
        inventory_path = root / INVENTORY.relative_to(PROJECT_ROOT)
        inventory = json.loads(gzip.decompress(inventory_path.read_bytes()))
    else:
        inventory_path, inventory = inventory_for_binary(root, report['binary_sha256'])
    build = inventory['build']
    qualify_runtime_source(build['runtime_source'], root, build['source_commit'],
                           require_current=require_current)
    if require_current:
        source = root / 'crates/tdns-policy/src/refresh.rs'
    else:
        source = subprocess.check_output(
            ['git', 'show', f"{build['source_commit']}:crates/tdns-policy/src/refresh.rs"], cwd=root)
    spans = refresh_spans(source)
    producer_commit = report.get('producer_commit', build['source_commit'])
    require(type(producer_commit) is str and re.fullmatch(r'[0-9a-f]{40}', producer_commit),
            'feed producer revision is missing or malformed')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', producer_commit, 'HEAD'],
                           cwd=root, check=False, capture_output=True).returncode == 0,
            'feed producer revision is not an ancestor')
    _validate(root, report, build['binary_sha256'], spans,
              source_commit=build['source_commit'], producer_commit=producer_commit,
              require_current=require_current)
    symbol = report['trials'][0]['cold']['occurrence']
    sites = [site for site in inventory['sites']
             if site['path'] == 'crates/tdns-policy/src/refresh.rs' and site['span'] in spans]
    require(len(sites) == len(spans) and all(
        site['span'] == span and same_record(site['compiled_occurrences'], [[symbol, index]])
        for index, (site, span) in enumerate(zip(sites, spans, strict=True))),
        'feed conditions differ from the compiled daemon inventory')
    return same_runtime_source(root, build['source_commit'], 'HEAD')


def validate(root, report):
    """Check the archived daemon against its original map and source coordinates."""
    base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
    _validate(root, report, base['binary_sha256'], SPANS)


def _validate(root, report, binary, spans, *, source_commit=None, producer_commit=None,
              require_current=False):
    require(report['binary_sha256'] == binary and len(report['trials']) == 2,
            'feed daemon or trial count differs')
    for key, path in [('source', 'crates/tdns-policy/src/refresh.rs'), ('collector', 'tools/decision-coverage/s04_feed.py'),
                      ('inputs', 'tools/reference/verify_feed_decisions.py')]:
        commit = source_commit if key == 'source' else (producer_commit or source_commit)
        content = ((root / path).read_bytes() if commit is None else
                   subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root))
        require(report[key + '_sha256'] == sha256(content).hexdigest(), 'feed inputs changed')
        if require_current:
            require(report[key + '_sha256'] == sha256((root / path).read_bytes()).hexdigest(),
                    'feed inputs changed')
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
