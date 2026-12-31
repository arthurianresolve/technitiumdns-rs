"""Verify pinned padded-reply observations and the matching Rust regression."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from compare_resolver_views import expected_assemblies
from replay_resolver_service import require
from reviewed_evidence import verify_group
from verify_s05_gap_evidence import default_cache_binary
from runtime_qualification import qualify_runtime_source as validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05/encrypted-padding'
CURRENT_REPORT = 'rust-regression-72b2ad10.json'


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)


def validate_original(record):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == 'S05-FORWARD-004', 'padding original case differs')
    sources = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
        'tools/reference/ResolverViews', 'tools/reference/ResolverReply/ResolverEcsUnsolicitedQuic.cs'],
        cwd=ROOT, text=True).splitlines()
    sources += ['tools/reference/capture_encrypted_padding.py',
                'evidence/s05/resolver-dot-padding-inputs.json', 'evidence/s05/resolver-doh-padding-inputs.json']
    require(set(record['source_sha256']) == set(sources) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'padding original source differs')
    require(re.fullmatch('[a-f0-9]{64}', record['runner_sha256']), 'padding runner build identity missing')
    expected = [(mode, repeat, padded) for mode in ('dot', 'doh')
                for repeat in ('a', 'b') for padded in (False, True)]
    rows = record['results']
    require([(row['mode'], row['repeat'], row['padded_peer']) for row in rows] == expected,
            'padding original route or control missing')
    ids = [row['process'] for row in rows]
    require(len(ids) == len(set(ids)) == 8 and all(type(pid) is int and pid > 0 for pid in ids),
            'padding original process reused')
    for row in rows:
        mode, padded = row['mode'], row['padded_peer']
        require(row['loaded_assemblies'] == expected_assemblies() and
                re.fullmatch('[a-f0-9]{64}', row['raw_sha256']), 'padding original assembly or raw digest differs')
        require(row['peer_queries'] == 1 and row['peer_query_bytes'] == 56 and row['peer_ttl'] == 60 and
                row['peer_reply_bytes'] == (107 if padded else 61) and
                row['peer_padding_bytes'] == (31 if padded else None) and
                row['dot_connections'] == (1 if mode == 'dot' else None), 'padding original peer control differs')
        first_id = (32320 if mode == 'dot' else 32220) + (2 if padded else 0)
        require(len(row['replies']) == 2, 'padding original warm reply missing')
        for index, reply in enumerate(row['replies']):
            require(reply['phase'] == ('cold' if index == 0 else 'warm') and
                    reply['id'] == first_id + index and reply['padding_bytes'] is None and
                    reply['wire_bytes'] == 72 and reply['address'] == '192.0.2.45' and reply['rcode'] == 0 and
                    reply['ad'] is False and reply['cd'] is False and reply['wire_edns_size'] == 1232,
                    'padding original client result differs')
            require(59 <= reply['ttl'] <= 60 and 59 <= reply['cached_ttl'] <= 60 and
                    reply['cached_types'] == [1], 'padding original direct cache differs')


def validate_rust(record, *, require_current=True):
    commit = record['source_commit']
    require(type(record['schema']) is int and record['schema'] == (3 if require_current else 1) and
            record['case'] == 'S05-FORWARD-004' and
            record['test'] == 's05_forward_004_padding_stays_on_the_encrypted_upstream_hop' and
            record['test_path'] == 'crates/tdnsd/tests/forwarding_config.rs' and
            record['rustc'].startswith('rustc 1.99.1 '), 'padding Rust case differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['test_sha256'] == hashlib.sha256(historical(commit, record['test_path'])).hexdigest() and
            record['cargo_lock_sha256'] == hashlib.sha256(historical(commit, 'Cargo.lock')).hexdigest(),
            'padding Rust test or lock source differs')
    if require_current:
        edns = 'crates/tdnsd/tests/forwarding_config/edns.rs'
        require(record['profile'] == 'release' and
                record['edns_sha256'] == hashlib.sha256(historical(commit, edns)).hexdigest() ==
                hashlib.sha256((ROOT / edns).read_bytes()).hexdigest(), 'padding release profile or EDNS fixture differs')
        path = 'tools/reference/capture_padding_regression.py'
        require(record['collector_sha256'] == hashlib.sha256(historical(commit, path)).hexdigest() ==
                hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), 'padding capture source differs')
        trials = record['trials']
        require(len({trial['pid'] for trial in trials}) == 2 and
                len({trial['log_sha256'] for trial in trials}) == 2 and
                all(type(trial['pid']) is int and trial['pid'] > 0 and
                    trial['child'] != trial['parent'] and
                    all(re.fullmatch(r'net:\[[0-9]+\]', trial[key]) for key in ('parent', 'child'))
                    for trial in trials), 'padding regression isolation differs')
    require(record['daemon_sha256'] == default_cache_binary('stock', current=require_current) and
            re.fullmatch('[a-f0-9]{64}', record['test_binary_sha256']) and record['isolated_target'] is True and
            set(record['build_logs_sha256']) == {'padding-clean-build.log', 'padding-clean-normal-build.log'} and
            all(re.fullmatch('[a-f0-9]{64}', digest) for digest in record['build_logs_sha256'].values()),
            'padding Rust build identity differs')
    require(record['features'] == 'default' and record['passed'] == 2 and
            record['protocols'] == ['dot', 'doh2'] and record['query_padding'] == [False, True] and
            all(type(value) is bool for value in record['query_padding']) and
            record['peer_padding_bytes'] == 31 and record['verified_replies'] == 16 and
            type(record['warm_peer_queries']) is int and record['warm_peer_queries'] == 0, 'padding Rust regression failed or coverage differs')
    require([trial['repeat'] for trial in record['trials']] == ['a', 'b'] and
            all(type(trial['exit_code']) is int and trial['exit_code'] == 0 and
                type(trial['passed']) is int and trial['passed'] == 1 and
                re.fullmatch('[a-f0-9]{64}', trial['log_sha256']) for trial in record['trials']),
            'padding Rust regression failed or coverage differs')


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'padding qualification mode must be boolean')
    verify_group(ROOT, [folder / 'original.json', folder / 'rust-regression.json'],
                 '59a5d3fe505d836c0e9ffd6402a31e4a8ec0a46b949f64d387eec5f044a97c76',
                 'historical encrypted padding comparison')
    original = json.loads((folder / 'original.json').read_bytes())
    validate_original(original)
    validate_rust(json.loads((folder / 'rust-regression.json').read_bytes()), require_current=False)
    verify_group(ROOT, [folder / 'rust-regression-7e69d01d.json'],
                 '78dcb60d38f64cf9d0981bbca0c67d7110263cf882b165aecde5407bb91ad39d',
                 'encrypted padding before the DNSSEC lifetime correction')
    verify_group(ROOT, [folder / 'rust-regression-bda7b2f8.json'],
                 '35038fe0e7df263270fdcdfe8acd8dfd8d2df8f3544d2d15304ac5b3c6340fb2',
                 'encrypted padding before the signature-expiry correction')
    verify_group(ROOT, [folder / 'rust-regression-48af38e9.json'],
                 '2d1c9a633526b0d36b9d14b2ccd729faedbf52b3db79f1aa208d2712d5854a74',
                 'encrypted padding before the release profile and separate EDNS fixture')
    verify_group(ROOT, [folder / 'rust-regression-316f4a59.json'], 'a9ebb671e2193cd635b43fab42feb2311436e2c8d0e192bcd477967f16cbb15c',
                 'previous encrypted padding regression')
    verify_group(ROOT, [folder / 'rust-regression-0ffdc971.json'],
                 '8a7891c6520748d0367e545f2857ffebf96ca206b11d8ea83d6a9260c788edd3',
                 'encrypted padding regression at 0ffdc971')
    verify_group(ROOT, [folder / 'rust-regression-c1ee97d7.json'],
                 '839c142a438d9310ea36ed94982b35cbd788a6808cd7b0667bb969ac0214f303',
                 'encrypted padding regression at c1ee97d7')
    verify_group(ROOT, [folder / 'rust-regression-bc8be5d9.json'],
                 '2f860f886d097c4cd76e3658378796b5eee2d7ec22aedf5daa39089489ac6989',
                 'encrypted padding regression at bc8be5d9')
    verify_group(ROOT, [folder / 'rust-regression-6e772bdb.json'],
                 '8a77e15bba8aab52763f4b42f56d6ade8607a56ffbeb495b91cb6ec0a9c2aba7',
                 'encrypted padding regression at 6e772bdb')
    verify_group(ROOT, [folder / 'rust-regression-97b09ef5.json'],
                 '68113c3fc9f49a986159603f2a4f14ff85d6c22ffb890de7c354691724067701',
                 'encrypted padding regression at 97b09ef5')
    verify_group(ROOT, [folder / 'rust-regression-83de0832.json'],
                 '740eb52fe7ed8f7406142fc5e5facd523d57f222f9ee176a187d19efde82269d',
                 'encrypted padding regression at 83de0832')
    verify_group(ROOT, [folder / 'rust-regression-b142287c.json'],
                 '4f26154c50bb8fa62ab88b012e63903f0636150714c19a368d779b29c9806410',
                 'encrypted padding regression at b142287c')
    verify_group(ROOT, [folder / 'rust-regression-c76eb208.json'],
                 '9eb94f4b6ba13f9f935b76bd806667f2db7a166595c29f722df6ef5c2bad0a90',
                 'encrypted padding regression at c76eb208')
    if require_current:
        path = folder / CURRENT_REPORT
        verify_group(ROOT, [path], '535fa701a4ca62c2c3b302cee80acc545e206b98febaa6c2739a41c4dcb98706',
                     'current encrypted padding regression')
        validate_rust(json.loads(path.read_bytes()))
    return sum(len(row['replies']) for row in original['results'])


if __name__ == '__main__':
    print(verify(), 'pinned encrypted-padding replies and the Rust regression verified.')
