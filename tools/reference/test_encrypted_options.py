"""Offline cross-checks for the encrypted peer diagnostics and their direct cache reads."""

import copy
import json
import re
import unittest

from capture_encrypted_options import CASES, CASE_ID, MODES, REPEATS, ROOT, expected_assemblies, inputs, sha
from compare_policy_lists import require


REPORT = CASES.with_name('original.json')


def validate(record):
    require(record['case'] == CASE_ID and record['schema'] == 1
            and record['assemblies'] == expected_assemblies()
            and (record['sdk'], record['runtime'], record['culture']) == ('10.0.405', '10.0.16', 'en-US')
            and re.fullmatch('[a-f0-9]{64}', record['runner_sha256']), 'reference identity differs')
    sources = record['sources']
    require(sources.get(str(CASES.relative_to(ROOT))) == sha(CASES)
            and all(sha(ROOT / name) == digest for name, digest in sources.items()),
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
