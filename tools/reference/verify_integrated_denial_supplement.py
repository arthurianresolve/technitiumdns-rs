"""Verify the retained supplemental denial pair against its archived builds."""

import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from observe_cache import verify_pair
from reviewed_evidence import verify_group
import replay_native_ecs_zero_denial as denial
from runtime_qualification import qualify_runtime_source

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / 'evidence/s05/integrated-denial-962e356f'
ARCHIVE_SHA = '6c34afe1427184becce63d01423a016c5ab4aedf0899fe94889352bfcd07d448'
PRE_PERSISTENCE = ROOT / 'evidence/s05/integrated-denial-4e0864be'
PRE_PERSISTENCE_SHA = 'a4788ea980cbcadb2754ebea0b9ca52eb1cb6446c6043dfa1f0cb53242d68ae8'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/integrated-denial-8c923d18'
PRE_NATIVE_QUIC_SHA = 'e329139348eb5ee9d895dc607c3ef13d1d1a9c474a707a3309bb60051b91c79f'
PRE_REPORT_TEST = ROOT / 'evidence/s05/integrated-denial-090b952a'
PRE_REPORT_TEST_SHA = '1885ff6ed740f56d98df841975be437cbf322455bcd9d43b552da0f622915284'
PRE_INDEXED_FIFO = ROOT / 'evidence/s05/integrated-denial-dde3bd9d'
PRE_INDEXED_FIFO_SHA = '32f7a9f304522d9d8c136b10c7413648d6cffe42c42fcd8ec9807045e4022795'
FOLDER = ROOT / 'evidence/s05/integrated-denial-ac045bc1'
SOURCE = 'ac045bc17e0de7651c2081a702215d97c237a6e8'
MANIFEST_SHA = 'fb7d1460dd64ad00fd5e7b2c7443e967ef997d0a85f523614656e34b29607f72'
FILES = ('candidate-a.json', 'candidate-b.json', 'comparison.json', 'cache.json')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(build=None, excluded_pids=()):
    verify_group(ROOT, sorted(ARCHIVE.glob('*.json')), ARCHIVE_SHA, 'previous supplemental denial pair')
    verify_group(ROOT, sorted(PRE_PERSISTENCE.glob('*.json')), PRE_PERSISTENCE_SHA, 'pre-persistence supplemental denial pair')
    verify_group(ROOT, sorted(PRE_NATIVE_QUIC.glob('*.json')), PRE_NATIVE_QUIC_SHA, 'pre-native-QUIC supplemental denial pair')
    verify_group(ROOT, sorted(PRE_REPORT_TEST.glob('*.json')), PRE_REPORT_TEST_SHA, 'pre-report-test supplemental denial pair')
    verify_group(ROOT, sorted(PRE_INDEXED_FIFO.glob('*.json')), PRE_INDEXED_FIFO_SHA, 'supplemental denial pair before FIFO indexing')
    raw = (FOLDER / 'manifest.json').read_bytes()
    require(sha(raw) == MANIFEST_SHA, 'supplemental denial manifest differs')
    manifest = json.loads(raw)
    require(type(manifest['schema']) is int and manifest['schema'] == 1
            and manifest['case'] == denial.CASE and manifest['capture_commit'] == SOURCE
            and set(manifest['files']) == set(FILES), 'supplemental denial identity or file set differs')
    for name in FILES:
        require(sha((FOLDER / name).read_bytes()) == manifest['files'][name],
                'supplemental denial observation differs')
    reference = manifest['build_record']
    require(reference['commit'] == SOURCE
            and reference['path'] == 'evidence/s05/integrated-forwarder-c76eb208/build.json',
            'supplemental denial retained build reference differs')
    raw = subprocess.check_output(['git', 'show', SOURCE + ':' + reference['path']], cwd=ROOT)
    require(sha(raw) == reference['sha256'], 'supplemental denial retained build changed')
    frozen = json.loads(raw)
    require(manifest['actual_build_source'] == frozen['source_commit']
            and manifest['stock_sha256'] == frozen['stock']['binary_sha256']
            and manifest['observer_sha256'] == frozen['observer']['binary_sha256'],
            'supplemental denial actual build identity differs')
    if build is not None:
        require(all(build[role]['binary_sha256'] == frozen[role]['binary_sha256']
                    for role in ('stock', 'observer')), 'supplemental denial parent images differ')
    for role in ('stock', 'observer'):
        info = frozen[role]
        qualify_runtime_source(info.get('runtime_source', frozen['runtime_source']),
                               ROOT, info['source_commit'], require_current=False)
    stocks = [FOLDER / f'candidate-{part}.json' for part in 'ab']
    reports = [json.loads(path.read_bytes()) for path in stocks]
    observers = json.loads((FOLDER / 'cache.json').read_bytes())
    pids = [report['process_id'] for report in reports] + [report['pid'] for report in observers]
    require(len(pids) == 4 and len(set(pids)) == 4
            and all(type(pid) is int and pid > 0 for pid in pids)
            and pids == manifest['process_ids'] and set(pids).isdisjoint(excluded_pids),
            'supplemental denial process identity reused')
    require(all(report['provenance']['source_commit'] == SOURCE
                and report['provenance']['daemon_executable_sha256'] == manifest['stock_sha256']
                for report in reports), 'supplemental denial stock producer or image differs')
    require(all(report['source'] == SOURCE and report['binary'] == manifest['observer_sha256']
                and report['instrumented_pool'] == frozen['observer']['overlay_sha256']
                and report['probe'] == frozen['observer']['probe_sha256'] for report in observers),
            'supplemental denial observer producer or image differs')
    spec, original = denial.inputs_and_reference()
    denial.verify_export(FOLDER, spec, original, require_current=False)
    verify_pair(FOLDER / 'cache.json', spec, stocks)
    comparison = json.loads((FOLDER / 'comparison.json').read_bytes())
    return dict(processes=4, cache_publications=sum(len(report['rows']) for report in observers),
                original_differences=len(comparison['differences_from_original']),
                accepted_pairs=0, review='pending independent review')


if __name__ == '__main__':
    print(verify())
