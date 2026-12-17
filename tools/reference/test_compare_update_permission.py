"""Independent mutation controls for S07 UPDATE capture review."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from compare_update_permission import INPUT, check_observation, paired, verify


class UpdatePermissionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observation = verify()['observation']
        cls.inputs = json.loads(INPUT.read_bytes())

    def changed(self):
        return copy.deepcopy(self.observation)

    def test_denied_reply_substitution(self):
        row = self.changed()
        row['observations'][0]['update_reply_hex'] = row['observations'][3]['update_reply_hex']
        with self.assertRaisesRegex(ValueError, 'reply wire'):
            check_observation(row, self.inputs)

    def test_prerequisite_removed_from_query(self):
        row = self.changed()
        row['observations'][1]['update_query_hex'] = row['observations'][0]['update_query_hex']
        with self.assertRaisesRegex(ValueError, 'query wire'):
            check_observation(row, self.inputs)

    def test_denied_update_changed_serial(self):
        row = self.changed()
        row['observations'][1]['state']['serial'] = 101
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_denied_update_changed_journal(self):
        row = self.changed()
        row['observations'][0]['state']['history'][0]['ttl'] += 1
        with self.assertRaisesRegex(ValueError, 'denied or unmet UPDATE changed journal'):
            check_observation(row, self.inputs)

    def test_restart_loses_added_record(self):
        row = self.changed()
        row['after_restart']['added'].clear()
        with self.assertRaisesRegex(ValueError, 'restart state'):
            check_observation(row, self.inputs)

    def test_ttl_only_second_record_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][5]['update_query_hex'])
        wire[-1] ^= 1
        row['observations'][5]['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'query wire'):
            check_observation(row, self.inputs)

    def test_denied_ttl_only_changed_rrset(self):
        row = self.changed()
        row['observations'][4]['state']['added'][0]['ttl'] = 90
        with self.assertRaisesRegex(ValueError, 'added RRset'):
            check_observation(row, self.inputs)

    def test_permitted_ttl_only_loses_serial_increment(self):
        row = self.changed()
        row['observations'][5]['state']['serial'] = 102
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_permitted_ttl_only_changes_intermediate_journal_serial(self):
        row = self.changed()
        states = [item['state'] for item in row['observations'][5:]] + [row['after_restart']]
        for state in states:
            state['history'][-2]['data'] = state['history'][-2]['data'].replace(' 103 ', ' 102 ')
        with self.assertRaisesRegex(ValueError, 'journal sequence'):
            check_observation(row, self.inputs)

    def test_ttl_only_probe_typed_ttl_changes(self):
        row = self.changed()
        row['observations'][5]['probe']['ttls'] = [60]
        with self.assertRaisesRegex(ValueError, 'typed TTL'):
            check_observation(row, self.inputs)

    def test_unsigned_tsig_required_loses_security_policy(self):
        row = self.changed()
        row['observations'][6]['state']['security_keys'] = []
        with self.assertRaisesRegex(ValueError, 'security policy keys'):
            check_observation(row, self.inputs)

    def test_unsigned_tsig_required_changes_allowed_type(self):
        row = self.changed()
        row['observations'][6]['state']['security_bindings'][0]['types'] = ['AAAA']
        with self.assertRaisesRegex(ValueError, 'security bindings'):
            check_observation(row, self.inputs)

    def test_unsigned_tsig_required_mutates_journal(self):
        row = self.changed()
        row['observations'][6]['state']['history'].append(
            row['observations'][6]['state']['history'][-1].copy()
        )
        with self.assertRaisesRegex(ValueError, 'journal length'):
            check_observation(row, self.inputs)

    def test_unknown_tsig_key_error_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][7]['update_reply_hex'])
        wire[-3] ^= 1
        row['observations'][7]['update_reply_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'reply wire'):
            check_observation(row, self.inputs)

    def test_bad_tsig_mac_query_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][8]['update_query_hex'])
        wire[-7] ^= 1
        row['observations'][8]['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'query wire'):
            check_observation(row, self.inputs)

    def test_valid_tsig_request_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][12]['update_query_hex'])
        wire[-7] ^= 1
        row['observations'][12]['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'request MAC mismatch'):
            check_observation(row, self.inputs)

    def test_valid_tsig_response_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][12]['update_reply_hex'])
        wire[-7] ^= 1
        row['observations'][12]['update_reply_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'response MAC mismatch'):
            check_observation(row, self.inputs)

    def test_valid_tsig_update_loses_serial_increment(self):
        row = self.changed()
        row['observations'][12]['state']['serial'] = 104
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_authenticated_unlisted_key_request_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][9]['update_query_hex'])
        wire[-7] ^= 1
        row['observations'][9]['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'request MAC mismatch'):
            check_observation(row, self.inputs)

    def test_authenticated_unlisted_key_response_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][9]['update_reply_hex'])
        wire[-7] ^= 1
        row['observations'][9]['update_reply_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'response MAC mismatch'):
            check_observation(row, self.inputs)

    def test_authenticated_unlisted_key_changes_serial(self):
        row = self.changed()
        row['observations'][9]['state']['serial'] = 104
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_signed_unlisted_owner_request_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][10]['update_query_hex'])
        wire[-7] ^= 1
        row['observations'][10]['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'request MAC mismatch'):
            check_observation(row, self.inputs)

    def test_signed_unlisted_type_response_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['observations'][11]['update_reply_hex'])
        wire[-7] ^= 1
        row['observations'][11]['update_reply_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'response MAC mismatch'):
            check_observation(row, self.inputs)

    def test_signed_unlisted_owner_cannot_publish(self):
        row = self.changed()
        row['observations'][10]['state']['unlisted_a_count'] = 1
        with self.assertRaisesRegex(ValueError, 'unlisted owner or type changed'):
            check_observation(row, self.inputs)

    def test_signed_unlisted_type_cannot_publish(self):
        row = self.changed()
        row['observations'][11]['state']['added_aaaa_count'] = 1
        with self.assertRaisesRegex(ValueError, 'unlisted owner or type changed'):
            check_observation(row, self.inputs)

    def test_post_restart_signed_request_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['post_restart_update']['update_query_hex'])
        wire[-7] ^= 1
        row['post_restart_update']['update_query_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'request MAC mismatch'):
            check_observation(row, self.inputs)

    def test_post_restart_signed_response_mac_changes(self):
        row = self.changed()
        wire = bytearray.fromhex(row['post_restart_update']['update_reply_hex'])
        wire[-7] ^= 1
        row['post_restart_update']['update_reply_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'response MAC mismatch'):
            check_observation(row, self.inputs)

    def test_post_restart_signed_update_loses_serial(self):
        row = self.changed()
        row['post_restart_update']['state']['serial'] = 106
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_post_restart_intermediate_journal_serial_changes(self):
        row = self.changed()
        for state in (row['post_restart_update']['state'], row['after_second_restart']):
            state['history'][22]['data'] = state['history'][22]['data'].replace(' 106 ', ' 105 ')
        with self.assertRaisesRegex(ValueError, 'post-restart UPDATE journal sequence'):
            check_observation(row, self.inputs)

    def test_second_restart_loses_ttl_change(self):
        row = self.changed()
        row['after_second_restart']['added'][0]['ttl'] = 120
        with self.assertRaisesRegex(ValueError, 'second UPDATE restart state drift'):
            check_observation(row, self.inputs)

    def test_loaded_assembly_digest_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            for label, pid in (('a', 10001), ('b', 10002)):
                row = self.changed()
                row['process'] = pid
                row['assemblies'][0]['sha256'] = '0' * 64
                (directory / f'reference-{label}.jsonl').write_text(json.dumps(row) + '\n')
            with self.assertRaisesRegex(ValueError, 'loaded assembly'):
                paired(directory)

    def test_same_process_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            row = self.changed()
            row['process'] = 10001
            for label in ('a', 'b'):
                (directory / f'reference-{label}.jsonl').write_text(json.dumps(row) + '\n')
            with self.assertRaisesRegex(ValueError, 'processes not independent'):
                paired(directory)


if __name__ == '__main__':
    unittest.main()
