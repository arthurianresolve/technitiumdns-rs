"""Verify the separate DoH size counter records and their application controls."""

import argparse
import copy
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from s03_cohort import CURRENT
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source
from verify_s03_listener_socket import digest, same

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
import s03_http_physical as capture

REPORT = CURRENT/'http-physical.json'
REPORT_HASHES = {
    'current-refresh-b882dd79': '1e6ed8dd1ad3ce3b7accb97a509f4072e9460c823135dfbf303935290187daf6',
    'current-refresh-281598fe': '7ff93a468cebb8e12ea9846bc9ce29199896b1fa95420a544b057c687f429bba',
    'current-refresh-4c99e593': '1b466b3e2b3d71b386a925d6848cbf7910e039c5a7690052445120db9d29596d',
}
ARCHIVE = ROOT/'evidence/s03/http-physical-pairs/report.json'
ARCHIVE_HASH = '2bd5f9028b1fd1cb6cb43f19a205a730e9f4a70bb19ab4131348dd4df0f40aa4'
AUTHORITY = 'fdeecd1832ef73e69c05c1397e2d6f7356b32897eba3b56e65f1dbea230d75e4'


def expected_blocks(case, records):
    streamed, header = records
    kind = case.split('/')[1]
    # The streaming cap rejects an undeclared oversized POST before
    # either invocation. Declared lengths go through the header path.
    target = None if kind == 'post-limit' else streamed if kind.startswith('post-') else header
    blocks = []
    for index in records:
        entered = int(index == target)
        short = int(entered and kind in ('get-short', 'post-short'))
        large = int(entered and kind in ('decoded-limit', 'declared-limit'))
        blocks.append(dict(physical_record=index, counters=[entered, short, large],
                           branches=[[short, entered-short], [large, entered-short-large]]))
    return blocks


def record_ids(metadata, disposition=None):
    if disposition is not None:
        return capture.bound_record_ids(disposition, metadata['symbol'])
    return capture.record_ids(metadata['binary_sha256']['instrumented'])


def validate(record, metadata, disposition=None):
    dynamic = {'namespace', 'parent_namespace', 'certificate_sha256', 'observations'}
    require(same({k: v for k, v in record.items() if k not in dynamic}, metadata)
            and dynamic <= record.keys() and digest(record['certificate_sha256'])
            and all(re.fullmatch(r'net:\[\d+\]', record[k]) for k in ('namespace', 'parent_namespace'))
            and record['namespace'] != record['parent_namespace'], 'HTTP evidence scope or namespace differs')
    seen = set()
    for row, (repeat, case, role) in zip(record['observations'], capture.SCHEDULE, strict=True):
        fields = {'case', 'repeat', 'role', 'authority_sha256', 'process', 'native_exit', 'outcome'}
        if role == 'instrumented':
            fields.update(('blocks', 'raw_sha256', 'archive_sha256'))
        require(set(row) == fields and same([row['repeat'], row['case'], row['role']], [repeat, case, role])
                and row['authority_sha256'] == AUTHORITY and same(row['native_exit'], 0)
                and same(row['outcome'], capture.http.expected(case)), 'HTTP schedule, exit or response differs')
        proc = row['process']
        key = proc['pid'], proc['start_ticks']
        require(set(proc) == {'pid', 'start_ticks', 'binary_sha256', 'namespace'}
                and proc['binary_sha256'] == metadata['binary_sha256'][role]
                and proc['namespace'] == record['namespace'] and all(type(n) is int and n > 0 for n in key)
                and key not in seen, 'HTTP process identity differs or repeats')
        seen.add(key)
        if role == 'instrumented':
            require(digest(row['raw_sha256']) and digest(row['archive_sha256'])
                    and same(row['blocks'], expected_blocks(case, record_ids(metadata, disposition))),
                    'HTTP physical counter attribution differs')
    return len(metadata['pairs'])


def audit(record, work, disposition, inventory, binary):
    llvm = capture.listener.llvm_tools(inventory)
    symbol = record['symbol']
    cfg = disposition['functions'][symbol]['live_mapping']['cfg']
    count = 0
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        raw = Path(temporary)/'http.profraw'
        for row in record['observations']:
            stem = f'{row["repeat"]}-{row["case"].replace("/", "-")}-{row["role"]}'
            require(same(json.loads((work/(stem+'.json')).read_bytes()), row), 'retained HTTP observation differs')
            archive = work/(stem+'.profraw.gz')
            require(not (work/(stem+'.profraw')).exists() and archive.exists() == (row['role'] == 'instrumented'),
                    'HTTP role and profile set differ')
            if row['role'] == 'ordinary':
                continue
            require(capture.listener.sha(archive) == row['archive_sha256'], 'HTTP archive differs')
            data = gzip.decompress(archive.read_bytes())
            require(sha256(data).hexdigest() == row['raw_sha256'], 'HTTP raw digest differs')
            blocks = capture.physical.read(data, disposition, binary=binary)[symbol]
            require(same(blocks, row['blocks']), 'HTTP raw counter blocks differ')
            raw.write_bytes(data)
            capture.crosscheck(raw, llvm, symbol, blocks, cfg, inventory['linked_totals']['profile_records'])
            count += 1
    return count


def controls(record, metadata, disposition=None):
    records = record_ids(metadata, disposition)

    def instrumented(r, kind):
        return next(row for row in r['observations'] if row['role'] == 'instrumented' and row['case'] == 'h2/'+kind)

    for change in (lambda r: r['observations'].pop(), lambda r: r.update(accepted_pair_credit=3),
                   lambda r: r['open_blocks'].clear(), lambda r: r['pairs'][0].update(record=records[0]),
                   lambda r: r['observations'][0].update(blocks=[]),
                   lambda r: r['observations'][0]['outcome'].update(status=200),
                   lambda r: r['observations'][2].update(process=r['observations'][0]['process']),
                   lambda r: instrumented(r, 'post-short')['blocks'].reverse(),
                   lambda r: instrumented(r, 'get-short')['blocks'][1]['branches'][1].__setitem__(1, 1),
                   lambda r: instrumented(r, 'post-limit').update(blocks=expected_blocks('h2/decoded-limit', records)),
                   lambda r: instrumented(r, 'declared-limit').update(blocks=expected_blocks('h2/post-limit', records)),
                   lambda r: instrumented(r, 'post-maximum')['blocks'][0]['counters'].__setitem__(0, True)):
        altered = copy.deepcopy(record)
        change(altered)
        try:
            validate(altered, metadata, disposition)
        except ValueError:
            continue
        raise ValueError('invalid HTTP physical observations credited')


def archived_bindings(record):
    """Reconstruct only the digest-pinned 1773846f campaign."""
    listener = capture.listener
    mapping = listener.mapping
    folder = ROOT/'evidence/s03/current-refresh-1773846f'
    ordinary_path = ROOT/'evidence/s03/multi-interface-udp/report-after-client-admission.json'

    def archived_sha(path):
        data = subprocess.check_output(['git', 'show', '4ca5ab89acfebf3b933d8e417f4d42776ea45628:'+path], cwd=ROOT)
        return sha256(data).hexdigest()

    require(listener.sha(folder/'mapping-dispositions.json') == record['mapping_sha256'] and
            listener.sha(ordinary_path) == 'e6575dcd72ba75b540d3fd50717138833d31bbf37f0cb937ab0f917170a69b4f',
            'archived HTTP mapping or ordinary executable record differs')
    disposition = json.loads((folder/'mapping-dispositions.json').read_bytes())
    require(listener.sha(folder/'inventory.json.gz') == disposition['inventory_sha256'] and
            all(archived_sha(p) == h for p, h in disposition['tool_sha256'].items()),
            'archived HTTP inventory or mapping tool differs')
    inventory = json.loads(gzip.decompress((folder/'inventory.json.gz').read_bytes()))
    build = inventory['build']
    qualify_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=False)
    ordinary = json.loads(ordinary_path.read_bytes())
    functions, totals = mapping.derive(inventory, disposition['filename_tables'], disposition['mapping_records'])
    require(same(functions, disposition['functions']) and same(totals, disposition['totals'])
            and build['source_commit'] == record['build_source_commit']
            and same_runtime_source(ROOT, ordinary['source_commit'], build['source_commit'])
            and record['binary_sha256'] == dict(instrumented=build['binary_sha256'], ordinary=ordinary['binary_sha256'])
            and all(archived_sha(p) == h for p, h in record['sources'].items()),
            'archived HTTP image, source or physical records differ')
    metadata = {k: v for k, v in record.items()
                if k not in ('namespace', 'parent_namespace', 'certificate_sha256', 'observations')}
    streamed, header = capture.bound_record_ids(disposition, record['symbol'])
    archived_pairs = capture.pair_proposals(streamed, header)
    require(same(metadata['pairs'], archived_pairs) and same(metadata['accepted_pair_credit'], 0),
            'archived pair proposal differs')
    return metadata, disposition, inventory


def verify(work=None, *, require_current=True, report_path=None, binary=None):
    require(type(require_current) is bool, 'qualification mode must be boolean')
    selected_report = report_path is not None
    if selected_report:
        require(require_current, 'candidate report must use current-source qualification')
        path = Path(report_path)
        digest = None
    else:
        digest = REPORT_HASHES.get(REPORT.parent.name) if require_current else ARCHIVE_HASH
        path = REPORT if require_current else ARCHIVE
        require(digest is not None, 'selected HTTP physical report has no pinned digest')
    data = path.read_bytes()
    if digest is not None:
        require(sha256(data).hexdigest() == digest, 'HTTP physical report changed')
    record = json.loads(data)
    metadata, disposition, inventory = capture.bindings() if require_current else archived_bindings(record)
    pairs = validate(record, metadata, disposition)
    controls(record, metadata, disposition)
    if work:
        require(binary is not None, 'raw HTTP audit requires the instrumented executable')
        print(audit(record, work, disposition, inventory, binary),
              'HTTP raw profiles reconstructed and checked against LLVM')
    return pairs


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--binary', type=Path, help='instrumented daemon for raw profile binding')
    parser.add_argument('--report', type=Path, help='validate a staged current-source report')
    parser.add_argument('--archived', action='store_true', help='check only the pinned 1773846f cohort')
    args = parser.parse_args()
    print(verify(args.work, require_current=not args.archived, report_path=args.report, binary=args.binary),
          'HTTP physical candidates and 12 rejection controls passed',
          '(archived only)' if args.archived else '(current runtime)')
