"""Compare the pinned server on DoT and DoH with the reviewed UDP reference."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from compare_resolver_validation import packet, same_record
from replay_daemon_dnssec import certificates, observations, wait_file
from replay_resolver_service import ROOT, fixture, require


def capture(mode, spec, index, expected):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        env = certificates(root)
        env.update(HOME=folder, NO_PROXY='*')
        host = 'peer.lab.example.com'
        endpoint = f'{host}:8854 (127.0.0.12:8854)' if mode == 'tls' else f'https://{host}:8854/dns-query (127.0.0.12)'
        inputs = root / 'inputs.json'
        inputs.write_text(json.dumps(dict(spec, transport=mode, peer=endpoint)))
        config = root / 'config'
        config.mkdir()
        binary = shutil.copytree(sys.argv[1], root / 'bin')
        cmd = [sys.argv[2], sys.argv[3], '--daemon-peer', mode, expected['scenario'], folder]
        trace = root / 'trace'
        with trace.open('wb') as output, subprocess.Popen(cmd, stdout=output) as peer:
            try:
                wait_file(root / 'key', peer)
                shutil.copyfile(root / 'root-anchors.xml', binary / 'root-anchors.xml')
                args = [ROOT / '.reference/dotnet/dotnet', binary / 'ResolverValidation.dll',
                        sys.argv[3], ROOT / 'evidence/s00/review-2026-12-15/reproduction.json',
                        ROOT / 'evidence/s04/core-wire-reference.json', inputs, str(index), config, trace]
                result = subprocess.run(args, env=env, stdout=subprocess.PIPE, timeout=15, check=True)
                header, *rows = [json.loads(line) for line in result.stdout.splitlines()]
                events = observations(root)
                print(mode, header['scenario'], header['validation'], 'process', header['process'],
                      'requests', len(events), 'reply codes', [r['rcode'] for r in rows])
                require(header['scenario'] == expected['scenario'] and header['validation'] is expected['validation'],
                        'reference scenario mismatch')
                require(events and all(x['transport'] == ('dot' if mode == 'tls' else 'doh2')
                                       and x['listener'] == '127.0.0.12:8854'
                                       and x['cd'] == x['do'] == expected['validation'] for x in events),
                        f'wrong encrypted route or flags {events}')
                for i, (row, query, baseline) in enumerate(zip(rows, spec['queries'], expected['replies'], strict=True)):
                    actual = packet(row, query, i, spec)
                    require(same_record(actual, baseline), f'{mode} {actual} differs from {baseline}')
                    require(row['peer_queries'] == len(events), 'unexpected warm query')
                return header['process']
            finally:
                peer.terminate()
                peer.wait(timeout=3)


if __name__ == '__main__':
    spec, reference = fixture('validation')
    for protocol in ('tls', 'https'):
        for index, expected in enumerate(reference['trials']):
            processes = {capture(protocol, spec, index, expected) for _ in range(2)}
            require(len(processes) == 2, 'reference process reused')
        print(protocol, 'two isolated reference runs matched all 15 UDP baseline observations.')
