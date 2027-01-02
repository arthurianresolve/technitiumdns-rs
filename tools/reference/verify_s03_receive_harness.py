"""Verify source-bound wildcard/concrete UDP and packet-truncation candidates."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source
from runtime_source import objects, same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = 'tools/decision-coverage/s03_udp_destination_single.py'
ARCHIVE = ROOT / 'evidence/s03/receive-harness-18046747'
ARCHIVE_GROUP_SHA = 'd26fc0cabe1bb339923860bdab08fd8b8e0587d26cc3ac6366b5730fb6a8f835'
PRE_FE9 = ROOT / 'evidence/s03/receive-harness-fe9b24ed'
PRE_FE9_SHA = 'dc287a42dbe5f5a1cfca33c413942865799aa16bb565b55421eae9247a05c2ba'
PREVIOUS = ROOT / 'evidence/s03/receive-harness-1e53ee8f'
PREVIOUS_SHA = 'b30ebc7b821c88aa001a8873f01be8d8c27f0ff1f160e84489dadb5f33b9ca78'
RESOURCE_FOLDER = ROOT / 'evidence/s03/receive-harness-30cd01f2'
PRE_TTL = ROOT / 'evidence/s03/receive-harness-70cfa3fb'
PRE_TTL_SHA = 'bd5fc62f18af0a385fb1df2e9ac9c607e43aa772c56e2b36a79e709e25a46db8'
PRE_EXPIRY = ROOT / 'evidence/s03/receive-harness-d91aae8d'
PRE_EXPIRY_SHA = '3c02e3678a4f958a2f75452614b5d0a23a22abcba3d0a3d9d9de7816f90407a6'
PRE_NATIVE4 = ROOT / 'evidence/s03/receive-harness-a7330b6f'
PRE_NATIVE4_SHA = '607a6ae7255d8aa73ab232be4670997749d653dafc9c31ba1830299d48cd1dac'
PRE_Q046 = ROOT / 'evidence/s03/receive-harness-b272ca45'
PRE_Q046_SHA = 'e51eceada344a03bd6b95fc380cef3cb0bd3d648f6492cd8faf5d76a5323cd76'
PRE_SHUTDOWN = ROOT / 'evidence/s03/receive-harness-68dc24e0'
PRE_SHUTDOWN_SHA = '1040a091403c5aa7102385d57a62aa0e0ebe651ee3f0cb3a7b44ae1c9728a314'
PRE_RELOAD = ROOT / 'evidence/s03/receive-harness-0ffdc971'
PRE_RELOAD_SHA = '72e866ae56c202399375d3a175b62896a54cef40584157f25cd42fdd089df8c7'
PRE_ADMISSION = ROOT / 'evidence/s03/receive-harness-1029825c'
PRE_ADMISSION_SHA = '0a3ac888a0c82b690027c106da11311a50737ae6fb67205afd96bb1c2d671e65'
PRE_DESCRIPTORS = ROOT / 'evidence/s03/receive-harness-6952ac57'
PRE_DESCRIPTORS_SHA = 'c2e961ca9f5dd5784329bf8e499e53308535e3a753f22cdb633e1548c6f2e0fd'
PRE_POOL = ROOT / 'evidence/s03/receive-harness-2cb17e64'
PRE_POOL_SHA = '3320746a103a11bb4e3c4156b226d804bc4fc5b103556ab81dbf92c195732399'
PRE_TARGET_MASK = ROOT / 'evidence/s03/receive-harness-c1ee97d7'
PRE_TARGET_MASK_SHA = 'e6c94bc6478b36fa02d0091574383bfab942e9d9fbd247488d88fdadf3ade4ce'
PRE_DOH_SESSIONS = ROOT / 'evidence/s03/receive-harness-09b11c12'
PRE_DOH_SESSIONS_SHA = 'b3b335e56d2736ac33ff2596e8483b6b389521e2e8150c1be77bfbb9f4df5fcf'
PRE_ROUTE_SHARING = ROOT / 'evidence/s03/receive-harness-beb8f437'
PRE_ROUTE_SHARING_SHA = 'ee064eee10d6d927ce2a59bfcb208f587db066d6b8b06aa3d885455b58c71ead'
PRE_SCHEMA_SIX = ROOT / 'evidence/s03/receive-harness-0679be00'
PRE_SCHEMA_SIX_SHA = '00ada0213ccb5eb8bd1ab2aff535fb98371e2fada3a9aaa79b54ef41dd480606'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s03/receive-harness-4d5426ec'
PRE_SCHEMA_SEVEN_SHA = '51ef24ae691704690e03870ef315355bc440169d80190f35a37e93b9bf21e21d'
PRE_ACCOUNTING = ROOT / 'evidence/s03/receive-harness-bc8be5d9'
PRE_ACCOUNTING_SHA = '3931a9f7a1b0fc113dbcedb4dff2bca17e5a9d7ee867294293dd3431edf0c80f'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s03/receive-harness-989de08f'
PRE_HTTPS_ORIGIN_SHA = '66f69cb84699d475cbd2332920c525fb0cde94769983cb5cf30d61b5401dcc67'
PRE_DOH_BODY = ROOT / 'evidence/s03/receive-harness-7664bbfc'
PRE_DOH_BODY_SHA = 'd635b1986fa5df965cb5c668b563209ce41d3a92d3e3bd8ea075777a7fcfe66f'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s03/receive-harness-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'e07d4eccdd1b188387703d5acda206434dfe174c347d342bfb2aef2912646442'
PRE_PERSISTENCE = ROOT / 'evidence/s03/receive-harness-97b09ef5'
PRE_PERSISTENCE_SHA = 'b1121c4f7b0dedb0ffe845b931d3ff89380df850f4eb7e040f67a720770ae366'
PRE_NATIVE_QUIC = ROOT / 'evidence/s03/receive-harness-83de0832'
PRE_NATIVE_QUIC_SHA = '280362081d96cf9f983f4ca092f897391790f722fc94f3d7b96e41ee88f4d07d'
PRE_INDEXED_CACHE = ROOT / 'evidence/s03/receive-harness-b142287c'
PRE_INDEXED_CACHE_SHA = 'f1a36ed1a9de219d74992bfc4fe95f54cc5d28fb34170f9618794e956cf15a9c'
PRE_63A2 = ROOT / 'evidence/s03/receive-harness-63a2c9c9'
PRE_63A2_SHA = '4c702d11ecbab6858474418d53466db28bde88a1f2d7974f4f723a39770ace7c'
PRE_035E = ROOT / 'evidence/s03/receive-harness-035e6622'
PRE_035E_SHA = 'f5a84de273a751b7cb2d84639bd9602c8e1787af4faf90c617a08ee3a8d1995b'
FOLDER = ROOT / 'evidence/s03/receive-harness-a6495687'
GROUP_SHA = '139ca443c3b7a781b24ad1c72ae008b50027949da0651bce401b52d2ab1347d8'
RESOURCE_SHA = '4b322909723967c1a7d176cec0f0365af6b6e579741fe8a211934d33c11e23f5'


def collector():
    spec = importlib.util.spec_from_file_location('s03_receive_collector', ROOT / COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def validate(report, *, current=True):
    require(type(current) is bool, 'receive qualification mode must be boolean')
    tool = collector()
    require(report['schema'] == tool.SCHEMA and report['daemon_release_credit'] is False
            and type(report['accepted_pair_credit']) is int and report['accepted_pair_credit'] == 0
            and report['release_critical_denominator'] is report['release_coverage_percent'] is None
            and report['review_status'] == 'pending independent review', 'receive scope or schema differs')
    commit = report['source_commit']
    require(type(commit) is str and re.fullmatch('[a-f0-9]{40}', commit) is not None,
            'receive source commit differs')
    qualify_runtime_source(report['runtime_source'], ROOT, commit, require_current=current)
    require(report['crate_tree'] == objects(ROOT, commit)['crates'], 'receive crate tree differs')
    paths = [str(path.relative_to(ROOT)) for path in (tool.SOURCE, tool.RUST, ROOT / COLLECTOR, ROOT / 'Cargo.lock')]
    require(set(report['inputs']) == set(paths), 'receive input set differs')
    sources = {}
    for path in paths:
        sources[path] = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
        require(hashlib.sha256(sources[path]).hexdigest() == report['inputs'][path],
                f'receive recorded source differs: {path}')
        if current:
            require((ROOT / path).read_bytes() == sources[path], f'receive current source differs: {path}')
    for key, path in (('source_sha256', paths[0]), ('harness_sha256', paths[1]), ('collector_sha256', COLLECTOR)):
        require(report[key] == report['inputs'][path], 'receive source identity differs')
    selected = tool.locations(sources[paths[0]].decode())
    tool.check_binding(sources[paths[1]].decode())
    require(report['source_sites'] == selected, 'receive source coordinates differ')
    build = report['build']
    require(report['profile'] == 'nightly optimized release harness'
            and build['flags'] == tool.FLAGS and build['profile'] == 'release'
            and build['target'] == 'x86_64-unknown-linux-gnu'
            and type(build['compiler']) is list and build['compiler'] and 'nightly' in build['compiler'][0]
            and 'host: x86_64-unknown-linux-gnu' in build['compiler']
            and all(digest(build[key]) for key in ('binary_sha256', 'build_log_sha256',
                                                  'harness_lock_sha256', 'manifest_sha256', 'harness_overlay_sha256'))
            and build['fresh_harness'] is True
            and build['harness_overlay_sha256'] == report['harness_sha256']
            and report['binary_sha256'] == build['binary_sha256'], 'receive build identity differs')
    profiles, processes = set(), set()
    for rows in (report['observations'], report['repeated_observations']):
        require([row['case'] for row in rows] == ['S03-UDP-DEST-RECEIVE-' + case.upper() for case in tool.CASES],
                'receive case schedule differs')
        for case, row in zip(tool.CASES, rows, strict=True):
            require(row['application'] == 'pass' and row['binary_sha256'] == build['binary_sha256']
                    and all(digest(row[key]) for key in ('profile_sha256', 'export_sha256', 'worker_sha256')),
                    'receive application or artifact identity differs')
            observed = row['execution']
            require(type(observed['pid']) is int and observed['pid'] > 0
                    and type(observed['exit_code']) is int and observed['exit_code'] == 0
                    and observed['isolated_loopback'] is True, 'receive isolated process identity differs')
            profiles.add(row['profile_sha256']); processes.add(observed['pid'])
            if case == 'truncated':
                require(row['stdout'] == 'truncated rejected oversized packet', 'receive truncation outcome differs')
            else:
                match = re.fullmatch(case + r' received one packet from 127\.0\.0\.1:([0-9]+) at 127\.0\.0\.1:([0-9]+)', row['stdout'])
                require(match is not None and all(0 < int(port) < 65536 for port in match.groups())
                        and match[1] != match[2], 'receive loopback packet outcome differs')
            for key, location, function, counts in (
                ('site', selected['receive'], 'Destination7receive', (0, 1) if case == 'concrete' else (1, 0)),
                ('truncation_site', selected['truncation'], 'receive_with_destination',
                 (1, 0) if case == 'truncated' else (0, 1)),
            ):
                site = row[key]
                if key == 'truncation_site' and case == 'concrete':
                    require(site is None, 'receive skipped truncation observation differs')
                    continue
                require(type(site['compiled_occurrence']) is str and function in site['compiled_occurrence']
                        and all(type(site[field]) is int for field in ('line', 'column', 'function_count', 'true_count', 'false_count'))
                        and (site['line'], site['column']) == (location['line'], location['column'])
                        and site['function_count'] == 1 and (site['true_count'], site['false_count']) == counts,
                        'receive isolated compiled occurrence differs')
        require(report['pairs'] == [tool.select_pair(rows[0], rows[1]),
                                    tool.select_pair(rows[0], rows[2], truncation=True)],
                'receive pair identity differs')
    require(len(profiles) == len(processes) == 6, 'receive profile or process identity reused')
    require(report['controls_rejected'] == tool.CONTROLS, 'receive rejection controls differ')
    return 2


def validate_repetition(reports, *, current=True):
    require(len(reports) == 2, 'receive independent build repetition missing')
    for report in reports:
        validate(report, current=current)
    first, second = reports
    require(same_runtime_source(ROOT, first['source_commit'], second['source_commit']) and first['inputs'] == second['inputs']
            and first['build']['binary_sha256'] != second['build']['binary_sha256']
            and len({row['profile_sha256'] for report in reports
                     for rows in (report['observations'], report['repeated_observations']) for row in rows}) == 12
            and len({row['execution']['pid'] for report in reports
                     for rows in (report['observations'], report['repeated_observations']) for row in rows}) == 12,
            'receive independent repetition reused a build, process or profile')
    return dict(candidate_pairs=2, physical_executions=12, accepted_pairs=0,
                release_critical_denominator=None, release_coverage_percent=None)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(GROUP_SHA is not None, 'receive current campaign is not qualified')
    from reviewed_evidence import verify_group
    # The previous capture embedded its checkout path in the compiled
    # source. Preserve its exact report bytes without reconstructing that path.
    archived = [ARCHIVE / name for name in ('a.json', 'b.json')]
    verify_group(ROOT, archived, ARCHIVE_GROUP_SHA, 'archived 18046747 receive harness')
    previous_checkout = [PRE_FE9 / name for name in ('a.json', 'b.json')]
    verify_group(ROOT, previous_checkout, PRE_FE9_SHA, 'archived fe9b24ed receive harness')
    for folder, digest in ((PREVIOUS, PREVIOUS_SHA), (RESOURCE_FOLDER, RESOURCE_SHA),
                           (PRE_TTL, PRE_TTL_SHA), (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_NATIVE4, PRE_NATIVE4_SHA), (PRE_Q046, PRE_Q046_SHA),
                           (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA), (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA),
                           (PRE_POOL, PRE_POOL_SHA),
                           (PRE_TARGET_MASK, PRE_TARGET_MASK_SHA),
                           (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
                           (PRE_ROUTE_SHARING, PRE_ROUTE_SHARING_SHA),
                           (PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA),
                           (PRE_SCHEMA_SEVEN, PRE_SCHEMA_SEVEN_SHA),
                           (PRE_ACCOUNTING, PRE_ACCOUNTING_SHA),
                           (PRE_HTTPS_ORIGIN, PRE_HTTPS_ORIGIN_SHA),
                           (PRE_DOH_BODY, PRE_DOH_BODY_SHA),
                           (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
                           (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
                           (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
                           (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
                           (PRE_63A2, PRE_63A2_SHA),
                           (PRE_035E, PRE_035E_SHA)):
        previous = [folder / name for name in ('a.json', 'b.json')]
        verify_group(ROOT, previous, digest, f'archived {folder.name}')
        validate_repetition([json.loads(path.read_bytes()) for path in previous], current=False)
    paths = [FOLDER / name for name in ('a.json', 'b.json')]
    verify_group(ROOT, paths, GROUP_SHA, 'current receive harness qualification')
    return validate_repetition([json.loads(path.read_bytes()) for path in paths], current=require_current)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path, nargs=2, metavar=('RUN_A', 'RUN_B'))
    args = parser.parse_args()
    if args.audit:
        reports = [json.loads((path / 'observations.json').read_bytes()) for path in args.audit]
        print(validate_repetition(reports))
        tool = collector()
        for path in args.audit:
            tool.replay(path.resolve())
    else:
        print(verify())


if __name__ == '__main__':
    main()
