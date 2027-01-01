"""Verify native caller receivers, independent deadlines and exact cleanup."""

import hashlib
import json
import re
import subprocess

import native_waiter_lifecycle as case
from compare_policy_lists import require
from runtime_source import validate_runtime_source

ARCHIVE_FOLDER = case.ROOT / 'evidence/s05/native-waiter-lifecycle'
ARCHIVE_SHA = '86f17fade39c7072107f98c55cc1f6d4510ab7ae9e8095c3ec1e479feff9fc1f'
COUNTER_FOLDER = case.ROOT / 'evidence/s05/native-waiter-lifecycle-counter-refresh'
ARCHIVES = {ARCHIVE_FOLDER: ARCHIVE_SHA, COUNTER_FOLDER: '2338ec695b69259b9a5a038e019ff23ba9b545864748cc393705ee2b0e9e8293'}
POOL_FOLDER = case.ROOT / 'evidence/s05/native-waiter-lifecycle-pool-refresh'
ARCHIVES[POOL_FOLDER] = '0363f743f566f82ab658f0a9fe159be6c4b1e9b09334560718d60f280cf873b7'
ENCRYPTED_FOLDER = case.ROOT / 'evidence/s05/native-waiter-lifecycle-encrypted-refresh'
ARCHIVES[ENCRYPTED_FOLDER] = '2af9a3645f431f72f90826aa985ad2b469c1c340957b64117d14b99816f80a6f'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-client-admission-refresh'] = '4e8b6bda56f4aa3618ccfe2cd6f0605350b52f7c3de5b23bbbcea6d426258fe3'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-accounting-refresh'] = 'f8e5a663cfdfb25c2507c40808c4426e2470d3a1e66220d3487fd49b959d9a92'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-material-refresh'] = '5235f3c2f6d5199f8ffe46d6126727eb0447f7f2c7553173b81365de1bb4ae99'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-f698fba4'] = 'a7c5a72ef60c16c6730e9b724a2eb54ac08734640c1a3c2e7395d1e9bd810732'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-56227688'] = 'e23d5c47477d1d204a17facb3c0557379d1d8657b5d3c36a3af976f7567f7874'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-5d958d51'] = '964ed2df4dfeabb52d6ac7a681fd435bb09f5eaec000ac225034579db3d42368'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-608c18b5'] = 'b0f9f4f97bda54152310b360e4884e26155afafb6a0dc05b70004cce0aaa131c'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-d91aae8d'] = '2f5f9e439deac97c7bfe8fb200652175cf49f4bf84ec8e3c12c7bdac9e073ca0'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-a7330b6f'] = '1272226d13ed2a881488e97dfa0f791c26309493f0d0c3425097ab8ce5e41392'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-b272ca45'] = 'd0ef5da1d63374c93b4af3153be4e6fa2c2da50e6db3cb6cf0493ca0b6699323'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-68dc24e0'] = 'ee9a9aa8ef3efac5108bf67a790bf015cabdf71c79b0b0cd9255161b3347aead'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-1a97c394'] = '173c11c988d89516c5df894a4b92d644e0dfbd2f52e1cc20652aaf26e4988498'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-6d33d34d'] = 'c9867247ee5030806e29d956a6ed3bcfe50dac0ace6fcfe3751dd270d131b77d'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-1029825c'] = '1581b09aef8de453e8223662a0a6943a30b453274d08e6d644847f173a42c0f9'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-7212323b'] = '1d8f415bed455bde86357cbe49ab09be87cfdf8da139a202848b72974c1b3c2b'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-2cb17e64'] = 'ee9953a11caedff2c1a1a16b5d65cea2273c6955686a83d0fbf1736288ae70c7'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-c1ee97d7'] = '5ef571c0a5d9662a00b331042df4fde0505e75accabc7d91ca6cbb506598d6f2'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-1f1f9700'] = '955721bd455e38c9c9384bea2237a6dfc813bdf8a811a2d1caa10d1016610fd0'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-beb8f437'] = 'e5f7b493cef5bd4f06fbd04a0cb66e5e5e2a42981b05d28fdad0f192153c94f2'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-4d5426ec'] = '9106a21c1a0c429995ce93e4c3636f4211aa30bcd81b9836f02f87021091a32b'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-bc8be5d9'] = '0f135c846e3929cec1aa95742c678b74d62c07942706da0b3fbe933e5532ba3a'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-989de08f'] = 'edf15f5ecab16ee08e445b18c6623efa4baafa78c50c397473be7ff312a7b995'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-7664bbfc'] = 'eb4ca536c5a8d748a6825ea3dada9a17231b8b5febb32a8c8110facd69e265d1'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-4ee10ea6'] = 'd8d479c29cd146f1e9643c52765a6335d1c04ba664c1183a999385b01bec3417'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-6e772bdb'] = 'a546fb4e02b752c8c0abf0949b34ee692cccb1b0310ce9fe991940e51f10ca09'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-97b09ef5'] = '21451815ec41a56d2d90098bb15535acd25d65ed07f43badfa20895fc9a63bba'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-f5fec7a8'] = 'e66d80249d8fc1934b21ef66c19a4ab1111c059260cf5020e00eb886e8cc45bf'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-6336c082'] = '2d1f1f001a35fda394f8e5f60b02424bd98fd2ef4c0310a2c55862ddc61da994'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-8dc1e5bf'] = '0c833cdc8763b95137675ef8595fc65ff0405847643ed78c3b10c09c516bb72d'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-83de0832'] = '277cd6c9c45ac85f23db0442ef4b2f4008e387eff9d5d126524ca9b944747ac4'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-15afeef1'] = '72299e762b47ee9650a98def08c016c71c91a1094d0b1b6c069ea8df7b1f3c84'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-ea0c373b'] = 'e33c9091a3a7da61786217c1e40f50a7a20843a4adeb3b699b7f99a0df16d2b3'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-3ce344e2'] = '389123eaa5503dfe8ad882a34464c8e1bced396d22df12ad944e6adeee7512ca'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-6dff0228'] = '15a92a433db76ecc16429f9e31b63b8c4b9569e55e719196f03d971ee6d5e973'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-78c490ac'] = '47eef33eeb22adbd6d724fe5b21dc816bad94d8871ebb469af0ffd3d4ae57894'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-b142287c'] = '1ac376e76e6d8ea859ebdba5173db1731d5d767e2119319c6557333c88363318'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-25274e1f'] = '1c8765940859003bd749e0ddc27544837cbbb04f3b54e82903202740a6181612'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-7a893706'] = '082557f15603cbb3c5dae10451d2adab49fb0ed88bf63edd23a05b6b2a198048'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-06311073'] = '6d9c188bc3455a2f4f173b829e0d6c0979f0038c38467ea4e497e09e334febf3'
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-dff63aee'] = '5a3b7ff5a2af2737e2ecc1aef7d3f1adb9a54979fffd7649880b83db4d522a06'
FOLDER = case.ROOT / 'evidence/s05/native-waiter-lifecycle-94451ca0'
GROUP_SHA = '98b614396f1055b97e9cd1d8e7cdc3d10411afc09de0fa570788f2d98c0c7513'
ADDITIONAL_CURRENT = {}
ARCHIVES[case.ROOT / 'evidence/s05/native-waiter-lifecycle-admission-refresh'] = '7b097e7ce4839bd470dce6557436e2d5e65931b67ff2d6844c7a44f0cbb7e261'


def client_limit_ms(commit):
    """The test pool inherits the resolver default. Explicit caller deadlines stay fixed."""
    change = 'f78dac808c9992153685e9c7464c2db4d34877e9'
    result = subprocess.run(['git', 'merge-base', '--is-ancestor', change, commit], cwd=case.ROOT)
    require(result.returncode in (0, 1), 'cannot identify the native waiter deadline revision')
    return 10_000 if result.returncode == 0 else 2500


def validate_rows(row, *, client_ms=10_000):
    mode, pid, rows = row['mode'], row['process']['pid'], row['observations']
    if mode.startswith('capacity-'):
        limit = int(mode.split('-')[1]); name = case.spec()['held_name']
        expected = [('attach', i, i + 1, False) for i in range(limit)]
        expected += [('waiter-rejected', None, limit, False), ('cancel', limit - 1, limit - 1, False),
                     ('worker-rejected', None, limit - 1, False), ('replacement', limit, limit, False)]
        expected += [('cancel-all', i, limit - i - 1, False) for i in range(limit)]
        expected += [('warm-after-all-cancelled', None, 0, True)]
    elif mode == 'deadlines':
        limit, name = 2, case.spec()['deadline_name']
        expected = [('short-attached', 0, 1, False), ('long-attached', 1, 2, False),
                    ('short-expired', 0, 1, False), ('replacement-attached', 2, 2, False),
                    ('survivors-completed', None, 0, True), ('warm-after-deadline', None, 0, True)]
    else:
        require(rows == [], 'existing control substituted for direct receiver probe')
        return
    require(len(rows) == len(expected), 'native waiter lifecycle phase missing')
    charge = None
    for snapshot, (phase, caller, waiting, complete) in zip(rows, expected, strict=True):
        limits = snapshot.get('limits')
        require(type(limits) is dict and set(limits) == {'workers', 'queue', 'waiters', 'client_ms', 'worker_ms'} and
                all(type(value) is int for value in limits.values()), 'native waiter limits missing or mistyped')
        require(all(type(snapshot[key]) is int for key in ('pid', 'waiters', 'workers', 'flights', 'entries', 'order', 'bytes', 'failures')) and
                (snapshot['caller'] is None or type(snapshot['caller']) is int) and
                (snapshot['receivers'] is None or type(snapshot['receivers']) is int) and
                (snapshot['task_finished'] is None or type(snapshot['task_finished']) is bool),
                'native waiter count missing or mistyped')
        charges = snapshot['charges']
        require(all(type(v) is int and v > 0 for v in charges) and
                len(charges) == int(complete) and snapshot['bytes'] == sum(charges),
                'native waiter cache byte reservation differs')
        if complete:
            if charge is None:
                charge = charges[0]
            require(charges == [charge], 'native waiter warm reservation churned')
        expected_row = dict(pid=pid, phase=phase, caller=caller, name=name, waiters=waiting,
                            workers=int(not complete), flights=int(not complete),
                            receivers=None if complete else waiting + 1,
                            task_finished=None if complete else False, entries=int(complete), order=int(complete),
                            bytes=sum(charges), charges=charges, failures=0,
                            limits=dict(workers=1, queue=0, waiters=limit, client_ms=client_ms, worker_ms=case.spec()['worker_ms']))
        require(snapshot == expected_row, 'native waiter attachment, task, deadline or retained state differs')


def validate(record, *, require_current=True):
    """Verify stock and observer builds against the same pinned resolver tests.

    The test-only observer exposes waiter transitions. Rebuild its overlay from
    the recorded source so a substituted stock binary cannot supply those observations."""
    frozen = case.spec()
    require((record['schema'], record['case'], record['schedule']) == (1, frozen['case'], frozen['schedule']),
            'native waiter campaign identity differs')
    build = record['build']; commit = build['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', commit) is not None, 'native waiter source revision invalid')
    require(build['source_sha256'] == case.source(commit, require_current=False), 'native waiter source binding differs')
    validate_runtime_source(build['runtime_source'], case.ROOT, commit, require_current=require_current)
    original = subprocess.check_output(['git', 'show', f'{commit}:{case.TESTS}'], cwd=case.ROOT)
    probe = subprocess.check_output(['git', 'show', f'{commit}:{case.PROBE}'], cwd=case.ROOT)
    pool = subprocess.check_output(['git', 'show', f'{commit}:{case.POOL}'], cwd=case.ROOT)
    require(set(build['variants']) == {'stock', 'observer'}, 'native waiter build variant missing')
    for role, variant in build['variants'].items():
        require(variant['test_source_sha256'] == hashlib.sha256(case.overlay_tests(original, probe) if role == 'observer' else original).hexdigest() and
                variant['pool_source_sha256'] == hashlib.sha256(case.overlay_pool(pool.decode()).encode() if role == 'observer' else pool).hexdigest(),
                'native waiter overlay source differs')
        for key in ('binary_sha256', 'build_log_sha256', 'build_artifacts_sha256'):
            require(re.fullmatch('[a-f0-9]{64}', variant[key]) is not None, 'native waiter build digest missing')
    require(build['variants']['stock']['binary_sha256'] != build['variants']['observer']['binary_sha256'],
            'native waiter stock substituted for observer')
    require(build['rustc'].startswith('rustc 1.99.1 ') and build['cargo'].startswith('cargo 1.99.1 ') and
            build['profile'] == 'test' and build['features'] == [] and
            build['command'] == ['cargo', '+1.99.1', 'test', '-p', 'tdns-resolver', '--lib', '--locked', '--offline',
                                 '--no-run', '--message-format=json'] and
            build['environment'] == dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4'),
            'native waiter toolchain, configuration or build command differs')
    require([(r['role'], r['mode'], r['repeat']) for r in record['results']] == case.profiles(), 'native waiter profile missing')
    client_ms = client_limit_ms(commit)
    ids = set()
    for row in record['results']:
        process = row['process']; pid = process['pid']
        require(type(pid) is int and pid > 0 and pid not in ids, 'native waiter process reused')
        ids.add(pid)
        require(process == dict(pid=pid, isolated_loopback=True, mode=row['mode']) and process['isolated_loopback'] is True and
                type(row['exit_code']) is int and row['exit_code'] == 0 and
                type(row['tests_passed']) is int and row['tests_passed'] == 1 and
                re.fullmatch('[a-f0-9]{64}', row['log_sha256']) is not None, 'native waiter execution identity differs')
        validate_rows(row, client_ms=client_ms)
    require(record['scope'] == 'default Linux library test configuration; synthetic loopback peers; no daemon socket or release coverage credit',
            'native waiter scope differs')
    return len(ids)


def verify_archive(folder=ARCHIVE_FOLDER):
    from reviewed_evidence import verify_group
    require(folder in ARCHIVES, 'unregistered native waiter archive')
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'],
                 ARCHIVES[folder], 'historical native waiter lifecycle')
    return validate(json.loads((folder / 'report.json').read_bytes()), require_current=False)


def verify_current(folder, digest, *, require_current=True):
    from reviewed_evidence import verify_group
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'], digest, 'native waiter lifecycle')
    require((folder / 'inputs.json').read_bytes() == (ARCHIVE_FOLDER / 'inputs.json').read_bytes(),
            'native waiter refresh changed the frozen inputs')
    return validate(json.loads((folder / 'report.json').read_bytes()), require_current=require_current)


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'native waiter qualification mode must be boolean')
    for archived in ARCHIVES:
        require(verify_archive(archived) == 26, 'historical native waiter matrix incomplete')
    for repeated, digest in ADDITIONAL_CURRENT.items():
        require(verify_current(repeated, digest, require_current=require_current) == 26,
                'additional current native waiter matrix incomplete')
    require(GROUP_SHA is not None, 'native waiter capture has not been reviewed')
    return verify_current(folder, GROUP_SHA, require_current=require_current)


if __name__ == '__main__':
    primary = verify()
    print(primary, 'primary current-source native waiter processes,',
          26 * len(ADDITIONAL_CURRENT), 'additional current processes and the frozen prior matrices verified.')
