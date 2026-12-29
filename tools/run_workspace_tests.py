#!/usr/bin/env python3
"""Run locked MSRV tests with private, socket-safe temporary paths on Linux."""

from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def test_environment():
    # Authority state canonicalizes paths, so a short symlink is insufficient.
    with TemporaryDirectory(prefix='tdns-', dir='/var/tmp') as data:
        temporary = Path(data).resolve()
        probe = temporary / 'tdns-control-cleanup-4294967295'
        probe.mkdir()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(probe / 'authority-control.sock'))
        finally:
            (probe / 'authority-control.sock').unlink(missing_ok=True)
            probe.rmdir()
        yield os.environ | dict(TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary))


def run(arguments, *, root=ROOT, output=None):
    command = ['cargo', '+1.99.1', 'test', '--locked', '--offline', *(arguments or ['--workspace'])]
    with test_environment() as environment:
        result = subprocess.run(command, cwd=root, env=environment, stdout=output, stderr=output)
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


def main():
    arguments = sys.argv[1:]
    if arguments[:1] == ['--']:
        arguments = arguments[1:]
    try:
        return run(arguments)
    except OSError as error:
        print(f'Workspace test environment failed: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
