"""Exercise a real socket batch spanning the 16-bit DNS transaction-ID boundary."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from profile_forwarding_tls import read_ready, sha256
from socket_trial import batch, channel, daemon, target


ROOT = Path(__file__).resolve().parents[2]


def capture(binary):
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        peer = stack.enter_context(channel())
        config = Path(work) / 'resolver.json'
        config.write_text(json.dumps(dict(views=[dict(clients='127.0.0.1/32', default=target(peer))])))
        process = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0',
                                             '--resolver-config', config))
        client = stack.enter_context(channel())
        client.connect(read_ready(process))
        result = batch(peer, [client], 65532, ['cold'] * 8, 8)
        return {key: result[key] for key in ('offered', 'replies', 'unanswered_ids', 'upstream')}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    record = dict(schema=1, first_ordinal=65532, batch_size=8, binary_sha256=sha256(binary),
                  source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  source_sha256={path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in
                                 ('tools/perf/check_socket_batch_wrap.py', 'tools/perf/socket_trial.py')})
    try:
        record['result'] = capture(binary)
        status = 0
    except struct.error as error:
        record['error'] = str(error)
        status = 1
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)
    raise SystemExit(status)
