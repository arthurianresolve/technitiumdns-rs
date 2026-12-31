"""Reject shifted mappings, merged profiles and unisolated receive captures."""

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import runtime_source
from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
import verify_s03_receive_harness as gate
from verify_s03_followup import validate_receive_pair, verify as verify_followup


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    's03_udp_destination_single', ROOT / 'tools/decision-coverage/s03_udp_destination_single.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class ReceiveHarnessSourceTests(unittest.TestCase):
    def test_fresh_checkouts_compile_the_same_harness_bytes(self):
        with tempfile.TemporaryDirectory() as work:
            for name in ('first', 'another checkout'):
                root = Path(work) / name
                source = root / collector.SOURCE.relative_to(ROOT)
                source.parent.mkdir(parents=True)
                source.touch()
                with patch.multiple(collector, ROOT=root, SOURCE=source):
                    output = collector.prepare_harness()
                    harness = output / 'harness.rs'
                    self.assertEqual(harness.read_bytes(), collector.RUST.read_bytes())
                    module = collector.check_binding(harness.read_text())
                    self.assertEqual((output / module).resolve(), source)
                    self.assertNotEqual(collector.prepare_harness(), output)

    def test_missing_or_ambiguous_binding_is_rejected(self):
        original = collector.RUST.read_text()
        before = '#[path = "../../crates/tdns-transport/src/udp_destination.rs"]'
        for source in (original + original, original.replace(before, 'mod different;')):
            with self.assertRaisesRegex(ValueError, 'module binding differs'):
                collector.check_binding(source)

    def test_locations_follow_source_and_reject_ambiguous_conditions(self):
        text = collector.SOURCE.read_text()
        locations = collector.locations(text)
        shifted = collector.locations('\n\n' + text)
        for key, location in locations.items():
            self.assertEqual(shifted[key], dict(line=location['line'] + 2, column=location['column']))
        for changed in (text.replace('MSG_TRUNC', 'MSG_CTRUNC'), text + text):
            with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                collector.locations(changed)

    def test_namespace_and_exit_identity_are_required(self):
        raw = dict(netns='net:[2]', parent_netns='net:[1]', links=['lo'], routes={'-4': [], '-6': []},
                   pid=17, exit_code=0)
        self.assertEqual(collector.execution(raw), dict(pid=17, exit_code=0, isolated_loopback=True))
        for key, value in (('netns', raw['parent_netns']), ('netns', True), ('pid', True),
                           ('exit_code', False), ('exit_code', 1), ('links', ['lo', 'eth0']),
                           ('routes', {'-4': [{'dst': 'default'}], '-6': []})):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, 'identity differs'):
                collector.execution(dict(raw, **{key: value}))

    def test_replay_uses_the_cargo_source_path_even_after_relocation(self):
        run = Path('/absent/producer checkout/.reference/s03-udp-receive.first')
        artifact = dict(target=dict(src_path=str(run / 'harness.rs')),
                        manifest_path=str(run / 'Cargo.toml'))
        source = collector.compiled_source(artifact)
        self.assertEqual(source, run / '../../crates/tdns-transport/src/udp_destination.rs')
        location = dict(line=5, column=12)
        function = dict(name='Destination7receive', count=1, filenames=[str(source)],
                        branches=[[5, 12, 5, 30, 1, 0, 0, 0, 4]])
        report = dict(data=[dict(functions=[function])])
        self.assertEqual(collector.branch(report, location, 'Destination7receive', source)['true_count'], 1)
        for other in (collector.SOURCE, Path(str(source).replace('.first', '.second'))):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, 'mapping is ambiguous'):
                collector.branch(report, location, 'Destination7receive', other)
        for index in (-1, True, 1):
            function['branches'][0][6] = index
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'file index'):
                collector.branch(report, location, 'Destination7receive', source)
        artifact['manifest_path'] = str(run.parent / 'Cargo.toml')
        with self.assertRaisesRegex(ValueError, 'build source path'):
            collector.compiled_source(artifact)

    def test_isolated_branch_rejects_repeated_counts_wrong_coordinates_and_copies(self):
        location = dict(line=5, column=12)
        function = dict(name='Destination7receive', count=1, filenames=[str(collector.SOURCE)],
                        branches=[[5, 12, 5, 30, 1, 0, 0, 0, 4]])
        report = dict(data=[dict(functions=[function])])
        self.assertEqual(collector.branch(report, location, 'Destination7receive', collector.SOURCE)['true_count'], 1)
        for mutation in ('merged', 'copy', 'column', 'boolean'):
            changed = copy.deepcopy(report)
            fn = changed['data'][0]['functions'][0]
            if mutation == 'merged':
                fn['count'] = 2
                fn['branches'][0][5] = 1
            elif mutation == 'copy':
                changed['data'][0]['functions'].append(copy.deepcopy(fn))
            elif mutation == 'column':
                fn['branches'][0][1] = 13
            else:
                fn['count'] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                collector.branch(changed, location, 'Destination7receive', collector.SOURCE)


class ReceiveHarnessEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(REQUALIFIED_EVIDENCE_FIXTURE, 'verify_s03_receive_harness'))
        cls.reports = [json.loads((gate.FOLDER / name).read_bytes()) for name in ('a.json', 'b.json')]

    def test_pinned_current_group_and_independent_builds(self):
        self.assertEqual(gate.verify(), dict(candidate_pairs=2, physical_executions=12, accepted_pairs=0,
                                            release_critical_denominator=None, release_coverage_percent=None))

    def test_mutations_reach_source_scope_build_and_observation_guards(self):
        changes = [
            (('daemon_release_credit',), True, 'scope or schema'),
            (('accepted_pair_credit',), False, 'scope or schema'),
            (('release_coverage_percent',), 100, 'scope or schema'),
            (('review_status',), 'approved', 'scope or schema'),
            (('inputs', 'crates/tdns-transport/src/udp_destination.rs'), '0' * 64, 'recorded source'),
            (('source_sites', 'receive', 'line'), 29, 'source coordinates'),
            (('source_sites', 'truncation', 'line'), 98, 'source coordinates'),
            (('build', 'fresh_harness'), False, 'build identity'),
            (('build', 'harness_overlay_sha256'), '0' * 64, 'build identity'),
            (('observations', 0, 'execution', 'isolated_loopback'), False, 'isolated process'),
            (('observations', 0, 'execution', 'exit_code'), False, 'isolated process'),
            (('observations', 0, 'site', 'function_count'), True, 'isolated compiled occurrence'),
            (('observations', 1, 'truncation_site'), {}, 'skipped truncation'),
            (('observations', 2, 'stdout'), 'truncated accepted oversized packet', 'truncation outcome'),
            (('controls_rejected',), collector.CONTROLS[:-1], 'rejection controls'),
        ]
        for path, value, reason in changes:
            report = copy.deepcopy(self.reports[0]); cell = report
            for key in path[:-1]:
                cell = cell[key]
            cell[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                gate.validate(report)

    def test_repetition_cannot_reuse_a_build_or_profile(self):
        with self.assertRaisesRegex(ValueError, 'reused a build'):
            gate.validate_repetition([self.reports[0], self.reports[0]])
        changed = copy.deepcopy(self.reports)
        changed[1]['observations'][0]['profile_sha256'] = changed[0]['observations'][0]['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'reused a build, process or profile'):
            gate.validate_repetition(changed)

    def test_current_runtime_guard_and_explicit_archive_mode(self):
        actual = runtime_source.runtime_objects

        def altered(root, ref):
            result = actual(root, ref)
            return dict(result, crates='0' * 40) if ref == 'HEAD' else result

        with patch.object(runtime_source, 'runtime_objects', side_effect=altered):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                gate.validate(self.reports[0])
            self.assertEqual(gate.validate(self.reports[0], current=False), 2)
        for mode in (None, 0, 1, 'false'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                gate.validate(self.reports[0], current=mode)

    def test_historical_receive_hash_remains_strict_and_source_bound(self):
        report = json.loads((ROOT / 'evidence/s03/udp-destination-harness-pairs-2ea9ffb.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'isolated receive harness identity differs'):
            validate_receive_pair(ROOT, report, report['crate_tree'])
        validate_receive_pair(ROOT, report, report['crate_tree'], require_current=False)
        report['source_sha256'] = collector.sha(collector.SOURCE)
        with self.assertRaisesRegex(ValueError, 'isolated receive harness identity differs'):
            validate_receive_pair(ROOT, report, report['crate_tree'], require_current=False)

    def test_followup_requires_current_receive_qualification_before_archiving(self):
        with patch.object(gate, 'verify', side_effect=ValueError('current receive qualification missing')):
            with self.assertRaisesRegex(ValueError, 'current receive qualification missing'):
                verify_followup(gate.ROOT, refresh_receive_harness=True)


if __name__ == '__main__':
    unittest.main()
