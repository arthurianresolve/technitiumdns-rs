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
from verify_s03_listener_socket import digest, same

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
import s03_http_physical as capture

REPORT = CURRENT/'http-physical.json'
REPORT_HASH = '87c7f061fef89f86cfaec4a9f204aea8a4fcf84d61590db3843f17d05b81a87a'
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


def record_ids(metadata):
    # Independent of the per-case observations, bound to the exact executable.
    return {
        'd9a9bc6ca2cd1b0b9077e59a4462b3e1091412f82f9fdbbf6138c88bdd6a50c4': (4937, 8907),
        '82353f22f09665cbae0f2f9e0697f0d1cd0c3d65fa2d7745ef076a89b824bf06': (4804, 10624),
        '63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c': (4800, 11908),
        '582ebd57c158ab51bbfe91ef5b940fc1ee8844e1f99e9f28af161301427c142e': (4804, 11186),
        'b8d7a14217985e72d5cefdeed9aadcc6a171dde37da1a55265abb417648c3fae': (4937, 10144),
        '05f4df737ba9c9f996afbb5dd18473a289791ab07666d24dc8905c79e3a86992': (4937, 10144),
    }[metadata['binary_sha256']['instrumented']]


def validate(record, metadata):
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
                    and same(row['blocks'], expected_blocks(case, record_ids(metadata))), 'HTTP physical counter attribution differs')
    return len(metadata['pairs'])


def audit(record, work, disposition, inventory):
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
            blocks = capture.physical.read(data, disposition)[symbol]
            require(same(blocks, row['blocks']), 'HTTP raw counter blocks differ')
            raw.write_bytes(data)
            capture.crosscheck(raw, llvm, symbol, blocks, cfg, inventory['linked_totals']['profile_records'])
            count += 1
    return count


def controls(record, metadata):
    records = record_ids(metadata)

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
            validate(altered, metadata)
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
            and build['source_commit'] == ordinary['source_commit'] == record['build_source_commit']
            and record['binary_sha256'] == dict(instrumented=build['binary_sha256'], ordinary=ordinary['binary_sha256'])
            and all(archived_sha(p) == h for p, h in record['sources'].items()),
            'archived HTTP image, source or physical records differ')
    metadata = {k: v for k, v in record.items()
                if k not in ('namespace', 'parent_namespace', 'certificate_sha256', 'observations')}
    streamed, header = record_ids(metadata)
    archived_pairs = [dict(pair, record=number) for pair, number in
                      zip(capture.PAIRS, (header, header, streamed), strict=True)]
    require(same(metadata['pairs'], archived_pairs) and same(metadata['accepted_pair_credit'], 0),
            'archived pair proposal differs')
    return metadata, disposition, inventory


def verify(work=None, *, require_current=True):
    require(type(require_current) is bool, 'qualification mode must be boolean')
    path, digest = (REPORT, REPORT_HASH) if require_current else (ARCHIVE, ARCHIVE_HASH)
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, 'HTTP physical report changed')
    record = json.loads(data)
    metadata, disposition, inventory = capture.bindings() if require_current else archived_bindings(record)
    pairs = validate(record, metadata)
    controls(record, metadata)
    if work:
        print(audit(record, work, disposition, inventory), 'HTTP raw profiles reconstructed and checked against LLVM')
    return pairs


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--archived', action='store_true', help='check only the pinned 1773846f cohort')
    args = parser.parse_args()
    print(verify(args.work, require_current=not args.archived), 'HTTP physical candidates and 12 rejection controls passed',
          '(archived only)' if args.archived else '(current runtime)')
