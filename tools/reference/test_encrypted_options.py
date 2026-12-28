"""Offline cross-checks for the encrypted peer diagnostics and their direct cache reads."""

import copy
from functools import cache
from hashlib import sha256
import json
import re
import subprocess
import unittest

from capture_encrypted_options import CASES, CASE_ID, MODES, REPEATS, ROOT, expected_assemblies, inputs, sha
from compare_policy_lists import require


REPORT = CASES.with_name('original.json')
CAPTURE = '8e06f9e6c250509d7b20ce0a3859f0d5ba1829f2'


@cache
def capture_sources():
    def blob(path):
        return subprocess.check_output(['git', 'show', f'{CAPTURE}:{path}'], cwd=ROOT)

    manifest = json.loads(blob(REPORT.relative_to(ROOT)))['sources']
    return {path: sha256(blob(path)).hexdigest() for path in manifest}


def validate(record):
    require(record['case'] == CASE_ID and record['schema'] == 1
            and record['assemblies'] == expected_assemblies()
            and (record['sdk'], record['runtime'], record['culture']) == ('10.0.405', '10.0.16', 'en-US')
            and re.fullmatch('[a-f0-9]{64}', record['runner_sha256']), 'reference identity differs')
    sources = record['sources']
    require(sources.get(str(CASES.relative_to(ROOT))) == sha(CASES)
            and sources == capture_sources(),
            'capture input changed')
    schedule = [(mode, repeat, case['id']) for mode in MODES for repeat in REPEATS for case in inputs()]
    rows = record['results']
    controls = record['padding_controls']
    require([(r['mode'], r['repeat'], r['case']) for r in rows] == schedule, 'missing or repeated EDE case')
    require([(r['mode'], r['repeat'], r['padded']) for r in controls] ==
            [(mode, repeat, flag) for mode in MODES for repeat in REPEATS for flag in (False, True)],
            'missing padding control')
    require(len({r['process'] for r in rows + controls}) == len({r['raw_sha256'] for r in rows + controls}) == 44
            and all(type(r['process']) is int and r['process'] > 0 and
                    re.fullmatch('[a-f0-9]{64}', r['raw_sha256']) for r in rows + controls),
            'process or raw observation reused')
    for row in rows:
        kind, errors = {
            'valid': ('BlockedCache', [[15, 35], [15, 35]]),
            'neutral': ('A', [[0], []]),
            'other': ('A', [[], []]),
        }.get(row['case'], ('FailureCache', [[23, 13], [23, 13]]))
        failed = kind == 'FailureCache'
        require(row['peer_work'] == [2 if failed else 1, 0] and len(row['replies']) == 2,
                'wrong retry count or missing warm read')
        for reply, codes in zip(row['replies'], errors, strict=True):
            require(reply['cache'] == kind and reply['rcode'] == (2 if failed else 0)
                    and reply['ede'] == codes and reply['cached_ttl'] in ((9, 10) if failed else (59, 60))
                    and (reply['ttl'] is None if failed else reply['ttl'] in (59, 60)),
                    'client or cached outcome changed')


class EncryptedOptionTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(REPORT.read_bytes())

    def test_paired_reference(self):
        self.assertEqual(sha(REPORT), 'f86203c63c6e6b07012ed2092e066345316d621cc4e7dd5bc4cd4277db79e949')
        validate(self.report)

    def test_rejects_substituted_observations(self):
        def corrupt(path, value):
            record = copy.deepcopy(self.report)
            at = record
            for key in path[:-1]:
                at = at[key]
            at[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate(record)

        corrupt(['sources', 'tools/reference/ResolverViews/Program.cs'], '0' * 64)
        corrupt(['assemblies', 'DnsServerCore'], '0' * 64)
        corrupt(['results', 0, 'process'], self.report['results'][1]['process'])
        corrupt(['results', 1, 'peer_work'], [1, 0])
        corrupt(['results', 7, 'peer_work'], [2, 1])
        corrupt(['results', 2, 'replies', 0, 'cached_ttl'], 11)
        corrupt(['results', 0, 'replies', 1, 'cache'], 'A')
        corrupt(['results', 8, 'replies', 1, 'ede'], [0])
        corrupt(['results', 7, 'replies', 0, 'ede'], [13, 23])
        corrupt(['results'], self.report['results'][:-1])
        corrupt(['padding_controls'], self.report['padding_controls'][:-1])


def validate_candidate(record):
    from observe_encrypted_options import NAMES, TESTS
    from runtime_source import validate_runtime_source

    require(record['commit'] == CAPTURE
            and record['schema'] == 1 and record['rustc'].startswith('rustc 1.99.1 ')
            and record['features'] == 'default', 'wrong Rust source or profile')
    validate_runtime_source(record['runtime'], ROOT, record['commit'], require_current=False)
    require(record['sources'].get('evidence/s05/encrypted-options/original.json') == sha(REPORT)
            and record['sources'].get('evidence/s05/encrypted-options/cases.json') == sha(CASES),
            'Rust used different original inputs')
    variants = record['variants']
    require(set(variants) == {'stock', 'observer'}
            and variants['stock']['daemon_sha256'] != variants['observer']['daemon_sha256'],
            'observer substituted for stock')
    seen = set()
    for role, variant in variants.items():
        trials = variant['trials']
        require([(row['repeat'], row['test']) for row in trials] ==
                [(repeat, test) for repeat in REPEATS for test in TESTS], 'incomplete Rust schedule')
        for trial in trials:
            actor = trial['worker']
            require(actor['child'] != actor['parent'] and actor['pid'] not in seen, 'worker isolation differs')
            seen.add(actor['pid'])
            cases = []
            if role == 'observer' and trial['test'] in TESTS[:2]:
                cases = inputs() if trial['test'] == TESTS[1] else [
                    dict(id=key, diagnostics=[]) for key in ('unpadded', 'padded')]
            schedule = [(owner, case) for owner in NAMES for case in cases]
            require(len(trial['cache']) == len(schedule), 'missing or unexpected cache observation')
            for (owner, case), entry in zip(schedule, trial['cache'], strict=True):
                diagnostics = case['diagnostics']
                require(entry['pid'] not in seen and entry['owner'] == owner and entry['case'] == case['id']
                        and entry['address'] == '192.0.2.45' and entry['ttl'] == 60 and entry['opt'] is False
                        and entry['selected'] is True and entry['diagnostics'] == [bytes(d).hex() for d in diagnostics]
                        and entry['charge'] == 1165 + sum(4 + len(d) for d in diagnostics),
                        'retained Rust entry, charge or selection differs')
                seen.add(entry['pid'])


class EncryptedCacheTests(unittest.TestCase):
    def setUp(self):
        path = CASES.with_name('candidate-8e06f9e6.json')
        self.assertEqual(sha(path), 'f27f76e5ee8d89264ba902c63bd0cccfcf7740285f3ec0950604fcb12204a72b')
        self.record = json.loads(path.read_bytes())

    def test_paired_candidate(self):
        validate_candidate(self.record)

    def test_cache_controls(self):
        for key, value in [('address', '192.0.2.46'), ('ttl', 59), ('opt', True), ('charge', 1166),
                           ('diagnostics', ['00']), ('selected', False), ('owner', 'other.example.')]:
            record = copy.deepcopy(self.record)
            record['variants']['observer']['trials'][0]['cache'][1][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'retained Rust entry'):
                validate_candidate(record)

    def test_roles_and_complete_schedule(self):
        variants = self.record['variants']
        for field in ('trials', 'daemon_sha256'):
            record = copy.deepcopy(self.record)
            record['variants']['stock'][field] = variants['observer'][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_candidate(record)
        variants['observer']['trials'].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete Rust schedule'):
            validate_candidate(self.record)
