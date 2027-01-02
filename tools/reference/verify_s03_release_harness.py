"""Qualify current release-harness candidates without transferring archived pair credit."""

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
COLLECTOR = 'tools/decision-coverage/s03_release_cases.py'
ARCHIVE = ROOT / 'evidence/s03/release-harness-e2918637'
ARCHIVE_GROUP_SHA = '8a8e8c715436778d143682d28f013c49da178db002418fcb1c7a010bd068342e'
PRIOR = ROOT / 'evidence/s03/release-harness-8f28c25d'
PRIOR_SHA = 'c3d17f2bf1a0c66a626c25bfa0b4c8dc86e16b5525d84b7419df090dd13c5483'
PRE_TTL = ROOT / 'evidence/s03/release-harness-current-30cd01f2'
PRE_TTL_SHA = '7bc407d1b6ccad7a0c65c22b26f71e7dc0534abf64e28c73f2c09b4dff7ee83d'
PRE_EXPIRY = ROOT / 'evidence/s03/release-harness-current-d91aae8d'
PRE_EXPIRY_SHA = 'd05e648792343b8565975808deb98ca119bf3ba50d24e12d7472e185e40e51ca'
PRE_NATIVE4 = ROOT / 'evidence/s03/release-harness-current-a7330b6f'
PRE_NATIVE4_SHA = '91d59e9671a398fee1c07cca779d38f24953bae363ea6fdaa2178baac21958bb'
PRE_Q046 = ROOT / 'evidence/s03/release-harness-current-b272ca45'
PRE_Q046_SHA = 'b7240dcd907c80b18c40140bc6fa36f0375ef06cac31f12ed74c6c47314a2ff9'
PRE_SHUTDOWN = ROOT / 'evidence/s03/release-harness-current-68dc24e0'
PRE_SHUTDOWN_SHA = 'a2ca30a7140fb2ff31350c4d8444e0e782ea26d926e54d64eac77be84502fd30'
PRE_RELOAD = ROOT / 'evidence/s03/release-harness-current-0ffdc971'
PRE_RELOAD_SHA = '0094302706c8eb79af2933ef1bf914e0a6de7a685865207d130d638eaf2e3776'
PRE_ADMISSION = ROOT / 'evidence/s03/release-harness-current-1029825c'
PRE_ADMISSION_SHA = 'f8ecd765aa0f50a644a2002ea45c2da24ebf34f52d793e5454c9febdd524822c'
PRE_DESCRIPTORS = ROOT / 'evidence/s03/release-harness-current-6952ac57'
PRE_DESCRIPTORS_SHA = '8fedb5d403d1f7accb977bfbe5bb5cf430e3310c6878fa27a09237b10c51c4e8'
PRE_POOL = ROOT / 'evidence/s03/release-harness-current-2cb17e64'
PRE_POOL_SHA = '18d83018ac4076df104f62367180b60f75bfe2f4aba8cddff6ea5b7aeb30cb54'
PRE_TARGET_MASK = ROOT / 'evidence/s03/release-harness-current-c1ee97d7'
PRE_TARGET_MASK_SHA = 'ccc83eaa9aedfb5766cc12762f095c5448419ed99b74a5e3e8b49683e941e4b0'
PRE_DOH_SESSIONS = ROOT / 'evidence/s03/release-harness-current-09b11c12'
PRE_DOH_SESSIONS_SHA = '932f42148ccf1b34cfc0815f968eeff27cf3e66198a761504a3a8ac9df7697fa'
PRE_ROUTE_SHARING = ROOT / 'evidence/s03/release-harness-current-beb8f437'
PRE_ROUTE_SHARING_SHA = '08ed47d6c092b4543444c35978b6b1aefb2f7f6f8262eb1072c743dc8ceae7cd'
PRE_SCHEMA_SIX = ROOT / 'evidence/s03/release-harness-current-0679be00'
PRE_SCHEMA_SIX_SHA = '2132dd3a9644bd4bf325a02bb09698fc1044709ae04117c3c43b85c7fd0fee74'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s03/release-harness-current-4d5426ec'
PRE_SCHEMA_SEVEN_SHA = '2591d4daae47d2ccc19098fcd294d5f817f0f0c6d7afc75243c9e9fd238c2809'
PRE_ACCOUNTING = ROOT / 'evidence/s03/release-harness-current-bc8be5d9'
PRE_ACCOUNTING_SHA = 'd1d9a5b0fe2f8afb76b23bdf13184603e47de4fec2003f7c54daf54245fc6c56'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s03/release-harness-current-989de08f'
PRE_HTTPS_ORIGIN_SHA = 'de55fed98e8510cdd9b10c6051fe244e75189f871aeabcef06b445fbd2a2e51f'
PRE_DOH_BODY = ROOT / 'evidence/s03/release-harness-current-7664bbfc'
PRE_DOH_BODY_SHA = '6eb3f5a255b0552bb99b5a2a7f7da39573ebadc53f6983ad7edb5df853ff8644'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s03/release-harness-current-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_SHA = '59f45721e5e985057aeedd16bf4533fb682ae3aae1f37952af3f16e2747d6f1a'
PRE_PERSISTENCE = ROOT / 'evidence/s03/release-harness-current-97b09ef5'
PRE_PERSISTENCE_SHA = '62284b83a9d28851f072f98f01cf4fa4edb62e01c30b33b5e1deaffb0a665c2a'
PRE_NATIVE_QUIC = ROOT / 'evidence/s03/release-harness-current-83de0832'
PRE_NATIVE_QUIC_SHA = 'aab9e1024faa5c96704f0b4ecb136f37f3beed3e02aaebc88a384894b7ec037a'
PRE_INDEXED_CACHE = ROOT / 'evidence/s03/release-harness-current-b142287c'
PRE_INDEXED_CACHE_SHA = '5c70739b5cc2a55512276cf6797c94ad28929fc73729ae2314ef581272ab6fad'
PRE_63A2 = ROOT / 'evidence/s03/release-harness-current-63a2c9c9'
PRE_63A2_SHA = 'be2787d33cc09839ae7d4dcddc3d02e1f00a55400a4d259fc037910df6d2488c'
PRE_035E = ROOT / 'evidence/s03/release-harness-current-035e6622'
PRE_035E_SHA = 'f217b8ede85976c3a9bcd50ac55043efa1dec098a7715cf4528db4f4d679bf6d'
FOLDER = ROOT / 'evidence/s03/release-harness-current-a6495687'
GROUP_SHA = 'a98b5c48857ebe7bb48440a077a626ab111206f76383163cc33724fb747ed770'
CONTROLS = ['wrong binary', 'same case', 'reused profile', 'wrong occurrence',
            'lost outcome', 'failed application', 'merged cases']
SCOPE = ('Separate release-profile harness binary; not tdnsd release coverage '
         'or a complete S03 denominator.')


def collector():
    spec = importlib.util.spec_from_file_location('s03_release_harness_collector', ROOT / COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def blob(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def validate(report, *, current=True):
    require(type(current) is bool, 'release-harness qualification mode must be boolean')
    require(report['schema'] == 'technitiumdns-rs.s03-release-profile-pairs.v2'
            and report['scope_limit'] == SCOPE
            and report['review_status'] == 'pending independent review',
            'release-harness schema or scope differs')
    commit = report['runtime_commit']
    require(type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit) is not None,
            'release-harness source commit differs')
    qualify_runtime_source(report['runtime_source'], ROOT, commit, require_current=current)
    require(report['crate_tree'] == objects(ROOT, commit)['crates'],
            'release-harness crate tree differs')
    tool = collector()
    paths = [str(path.relative_to(ROOT)) for path in
             (tool.RUST, tool.PEER, tool.EGRESS, tool.CRYPTO, ROOT / 'Cargo.lock', ROOT / COLLECTOR)]
    require(set(report['inputs']) == set(paths), 'release-harness input set differs')
    sources = {path: blob(commit, path) for path in paths}
    for path, data in sources.items():
        require(report['inputs'][path] == hashlib.sha256(data).hexdigest(),
                f'release-harness recorded source differs: {path}')
        if current:
            require((ROOT / path).read_bytes() == data,
                    f'release-harness current input differs: {path}')
    sites = []
    for name, path, function, statement, condition, _ in tool.SELECTORS:
        relative = str(path.relative_to(ROOT))
        line, column = tool.condition_location(sources[relative].decode(), function, statement, condition)
        sites.append(dict(id=name, path=relative, line=line, column=column, function=function))
    require(report['source_sites'] == sites, 'release-harness source locations differ')
    build = report['build']
    require(build['flags'] == tool.FLAGS and build['profile'] == 'release'
            and build['target'] == 'x86_64-unknown-linux-gnu'
            and type(build['compiler']) is list and build['compiler']
            and 'nightly' in build['compiler'][0]
            and 'host: x86_64-unknown-linux-gnu' in build['compiler']
            and all(digest(build[key]) for key in ('binary_sha256', 'build_log_sha256',
                                                  'harness_lock_sha256', 'certificate_sha256')),
            'release-harness build identity differs')
    rows = report['observations']
    require([row['case'] for row in rows] == list(tool.CASES)
            and len({row['profile_sha256'] for row in rows}) == 4,
            'release-harness case schedule or distinct profiles differ')
    for index, row in enumerate(rows):
        require(row['application'] == 'pass' and row['binary_sha256'] == build['binary_sha256']
                and all(digest(row[key]) for key in ('profile_sha256', 'stdout_sha256', 'export_sha256')),
                'release-harness application or artifact identity differs')
        expected = {
            0: 'S03-EGRESS-DEADLINE-001 connected 127.0.0.1:54099',
            1: 'S03-EGRESS-DEADLINE-002 timeout no-connection 127.0.0.1:54099',
            2: ('S03-TLS-POLICY-001 accepted-tls12 accepted-classical13 digest '
                + build['certificate_sha256']),
        }
        output = row['application_output']
        if index < 3:
            require(output == expected[index], 'release-harness application outcome differs')
        else:
            prefix = 'S03-TLS-POLICY-002 rejected-tls12 rejected-classical13 digest '
            require(output.startswith(prefix) and digest(output[len(prefix):])
                    and output[len(prefix):] != build['certificate_sha256'],
                    'release-harness required-policy outcome differs')
        require(row['stdout_sha256'] == hashlib.sha256((output + '\n').encode()).hexdigest()
                and row['peer_observation'] == (None if index < 2 else
                    tool.TLS_DEFAULT_PEER if index == 2 else tool.TLS_REQUIRED_PEER),
                'release-harness stdout or peer outcome differs')
        selected = [selector for selector in tool.SELECTORS if row['case'] in selector[-1]]
        require(set(row['sites']) == {selector[0] for selector in selected},
                'release-harness condition set differs')
        for name, _, function, *_ in selected:
            observed = row['sites'][name]
            require(type(observed['compiled_occurrence']) is str
                    and function in observed['compiled_occurrence']
                    and all(type(observed[key]) is int and observed[key] in (0, 1)
                            for key in ('true_count', 'false_count'))
                    and [observed['true_count'], observed['false_count']] ==
                    ([0, 1] if index % 2 == 0 else [1, 0]),
                    'release-harness isolated condition occurrence differs')
    pairs = [tool.pair(*[row for row in rows if row['case'] in selector[-1]], selector[0])
             for selector in tool.SELECTORS]
    require(report['pairs'] == pairs and report['controls_rejected'] == CONTROLS,
            'release-harness candidate pairs or rejection controls differ')
    return 4


def validate_repetition(reports, *, current=True):
    require(len(reports) == 2, 'release-harness independent repetition missing')
    for report in reports:
        validate(report, current=current)
    first, second = reports
    require(same_runtime_source(ROOT, first['runtime_commit'], second['runtime_commit'])
            and first['inputs'] == second['inputs'] and first['source_sites'] == second['source_sites']
            and first['build']['binary_sha256'] != second['build']['binary_sha256']
            and first['build']['certificate_sha256'] != second['build']['certificate_sha256']
            and len({row['profile_sha256'] for report in reports
                     for row in report['observations']}) == 8,
            'release-harness repetition reused build, certificate or profile identity')
    return dict(candidate_pairs=4, repeated_executions=8, accepted_pairs=0,
                release_critical_denominator=None, release_coverage_percent=None)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(GROUP_SHA is not None, 'release-harness campaign is not qualified')
    from reviewed_evidence import verify_group
    for folder, digest in ((ARCHIVE, ARCHIVE_GROUP_SHA), (PRIOR, PRIOR_SHA), (PRE_TTL, PRE_TTL_SHA), (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_NATIVE4, PRE_NATIVE4_SHA), (PRE_Q046, PRE_Q046_SHA),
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
        archived = [folder / name for name in ('a.json', 'b.json')]
        verify_group(ROOT, archived, digest, folder.name)
        validate_repetition([json.loads(path.read_bytes()) for path in archived], current=False)
    paths = [FOLDER / name for name in ('a.json', 'b.json')]
    verify_group(ROOT, paths, GROUP_SHA, 'current release-harness qualification')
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
