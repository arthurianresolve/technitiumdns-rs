"""Exercise failed start, pending shutdown and ordinary socket restart in the disposable build."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import tempfile

from diagnostic import NAMES, VARIANTS, channel, prime, process, query, read_name, require, sha
from referral import require_loopback


def exercise(binary):
    require_loopback()
    require(not {'Q042_VARIANT', 'Q042_RECORD'}.intersection(os.environ), 'preselected receiver')
    manifest = json.loads((binary.parents[2] / 'overlay.json').read_bytes())
    require(sha(binary) == manifest['binary'], 'unexpected experimental executable')
    with tempfile.TemporaryDirectory() as work:
        failed = subprocess.run([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:54058',
                                 '--upstream-udp', '127.0.0.1:54059'], cwd=work, timeout=5,
                                env=dict(os.environ, Q042_VARIANT='unsupported'), capture_output=True)
        require(failed.returncode == 1 and b'unknown Q042 variant' in failed.stderr and
                b'DNS listening' not in failed.stdout, 'unexpected startup result')
        for mode in (*VARIANTS, None):
            with ExitStack() as stack:
                path = Path(work) / (mode or 'restart')
                os.environ['Q042_RECORD'] = str(path)
                if mode:
                    os.environ['Q042_VARIANT'] = mode
                else:
                    del os.environ['Q042_VARIANT']
                peer = stack.enter_context(channel())
                client = stack.enter_context(channel())
                _, address = stack.enter_context(process('experiment', binary, work, peer, None))
                client.connect(address)
                prime(peer, client, 'warm', 1)
                require(path.read_text().split()[0] == (mode or 'control'), 'wrong restart path')
                if mode:
                    # Hold the only upstream response. Context exit must still terminate
                    # the daemon cleanly within five seconds and release the fixed port.
                    client.send(query(2, NAMES['negative'], 1, 0x100))
                    wire, remote = peer.recvfrom(4096)
                    require(remote[0] == '127.0.0.1' and read_name(wire, 12)[0] == NAMES['negative'],
                            'missing in-flight work')
    return dict(binary=sha(binary), startup_rejected=True, shutdown=list(VARIANTS), restart='control')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('experiment', type=Path)
    print(json.dumps(exercise(parser.parse_args().experiment.resolve(strict=True))))
