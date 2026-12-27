"""Release comparison data before discovering and running the offline tests."""

from pathlib import Path
import subprocess
import sys
import unittest


def verify_in_phases(script):
    script = Path(script).resolve()
    root = script.parents[2]
    command = [sys.executable, '-B', '-u', str(script), '--comparisons-only']
    comparisons = subprocess.run(command, cwd=root, check=False)
    if comparisons.returncode:
        # Preserve signal failures as conventional nonzero shell statuses.
        return comparisons.returncode if comparisons.returncode > 0 else 128 - comparisons.returncode
    print('Comparison replay completed. Running reference tests in a fresh process.', flush=True)
    tests = unittest.defaultTestLoader.discover(str(script.parent))
    return 0 if unittest.TextTestRunner().run(tests).wasSuccessful() else 1
