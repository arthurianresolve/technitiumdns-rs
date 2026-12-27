"""Rejection controls for the local policy syscall observer."""

from pathlib import Path
import unittest

from verify_policy_check_io import validate


class PolicyIoTests(unittest.TestCase):
    def setUp(self):
        self.binary = Path('/synthetic/tdnsd')
        self.traces = [['bind(3, {sa_family=AF_INET, sin_addr=inet_addr("127.0.0.1")}, 16) = 0']]
        for status, count in [(0, 77), (1, 8), (2, 21)]:
            for _ in range(count):
                self.traces.append([
                    'execve("/synthetic/tdnsd", ["tdnsd", "policy", "check"], []) = 0',
                    'socketpair(AF_UNIX, SOCK_STREAM, 0, [6, 7]) = 0',
                    f'exit_group({status}) = ?',
                ])

    def test_control_and_all_processes_required(self):
        self.assertEqual(validate(self.traces, self.binary)['processes'], 106)
        for incomplete in (self.traces[1:], self.traces[:-1]):
            with self.assertRaisesRegex(ValueError, 'control or wrong CLI process counts'):
                validate(incomplete, self.binary)

    def test_extra_network_work_or_missing_exit_is_rejected(self):
        for call in ('socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 8', 'sendto(8, ...) = 42',
                     'clone(...) = 12', 'exit_group(0) = ?'):
            with self.subTest(call=call):
                self.traces[1].insert(2, call)
                with self.assertRaisesRegex(ValueError, 'unexpected network or process call'):
                    validate(self.traces, self.binary)
                self.traces[1].pop(2)
        self.traces[1].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete CLI observation'):
            validate(self.traces, self.binary)
