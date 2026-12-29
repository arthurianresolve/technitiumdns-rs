"""Catch missing aggregate history bindings before the expensive archive replay."""

import builtins
from pathlib import Path
import symtable
import unittest


class AggregateBindingsTests(unittest.TestCase):
    def test_driver_references_have_module_bindings(self):
        path = Path(__file__).with_name('verify_evidence.py')
        table = symtable.symtable(path.read_text(), str(path), 'exec')
        implicit = set(vars(builtins)) | {'__file__', '__name__'}
        missing = {symbol.get_name() for symbol in table.get_symbols()
                   if symbol.is_referenced() and not symbol.is_assigned()
                   and not symbol.is_imported() and symbol.get_name() not in implicit}
        self.assertEqual(missing, set())


if __name__ == '__main__':
    unittest.main()
