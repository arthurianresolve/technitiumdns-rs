import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from observe_cache import verify, verify_pair
from observe_private_cache import ROOT, check
from replay_native_ecs_private import INPUT, validate_candidate


class EcsPublicationTests(unittest.TestCase):
    folder = ROOT / 'evidence/s05'

    def test_private_publication_belongs_to_the_measured_process_and_route(self):
        record = json.loads((self.folder / 'resolver-ecs-private-publication-67341aa.json').read_bytes())
        pub = record['runs'][2]['publications'][0]
        with patch.dict(pub, pid=record['runs'][0]['report']['process_ids'][0]):
            with self.assertRaisesRegex(ValueError, 'publication count or process'):
                check(record)
        for field, value in [('exact', False), ('route', False), ('source', 24), ('flight', True)]:
            with self.subTest(field=field), patch.dict(pub['cache'], {field: value}):
                with self.assertRaisesRegex(ValueError, 'unscoped publication'):
                    check(record)

    def test_warm_peer_silence_requires_an_integer_count(self):
        record = json.loads((self.folder / 'resolver-ecs-private-publication-67341aa.json').read_bytes())
        rows = record['runs'][0]['report']['results']
        with patch.dict(rows[0], peer_requests=[1, False]):
            with self.assertRaisesRegex(ValueError, 'cold/warm peer work'):
                validate_candidate(rows, json.loads(INPUT.read_bytes()))

    def test_denial_observer_source_and_processes(self):
        folder = self.folder / 'resolver-ecs-zero-denial-native-current-67341aa'
        spec = json.loads((self.folder / 'resolver-ecs-zero-denial-inputs.json').read_bytes())
        stock = [folder / f'candidate-{label}.json' for label in ('a', 'b')]
        pair = json.loads((folder / 'cache.json').read_bytes())
        with patch.dict(pair[0]['rows'][0]['entries'][0], retry=0):
            with self.assertRaisesRegex(ValueError, 'invalid scoped cache state'):
                verify(pair[0]['rows'], spec)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'cache.json'
            for item in pair:
                item['instrumented_pool'] = '0' * 64
            path.write_text(json.dumps(pair))
            with self.assertRaisesRegex(ValueError, 'cache provenance'):
                verify_pair(path, spec, stock)
            pair = json.loads((folder / 'cache.json').read_bytes())
            pair[0]['pid'] = json.loads(stock[1].read_bytes())['process_id']
            path.write_text(json.dumps(pair))
            with self.assertRaisesRegex(ValueError, 'processes must be distinct'):
                verify_pair(path, spec, stock)
