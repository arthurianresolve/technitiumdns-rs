"""Catch missing aggregate history bindings before the expensive archive replay."""

import builtins
from pathlib import Path
import symtable
import unittest


class AggregateBindingsTests(unittest.TestCase):
    def test_driver_and_sections_have_module_bindings(self):
        folder = Path(__file__).parent
        paths = [folder / 'verify_evidence.py', *sorted((folder / 'evidence_checks').glob('*.py'))]
        implicit = set(vars(builtins)) | {'__file__', '__name__'}
        for path in paths:
            with self.subTest(path=path.name):
                table = symtable.symtable(path.read_text(), str(path), 'exec')
                bound = implicit | {symbol.get_name() for symbol in table.get_symbols()
                                    if symbol.is_assigned() or symbol.is_imported()}
                self.assertEqual(self.missing_globals(table, bound), set())

    def missing_globals(self, table, bound):
        missing = {symbol.get_name() for symbol in table.get_symbols()
                   if symbol.is_global() and symbol.is_referenced()
                   and symbol.get_name() not in bound}
        for child in table.get_children():
            missing.update(self.missing_globals(child, bound))
        return missing


if __name__ == '__main__':
    unittest.main()
