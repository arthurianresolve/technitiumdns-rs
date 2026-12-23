"""Capture packet-bound original response DO and signature fields on three routes."""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from compare_resolver_iterative import expected_peer
from compare_resolver_validation import packet, same_record
from observe_s05_cache import sha
from policy_report_wire import record_sections
from replay_daemon_dnssec import certificates, observations, wait_file
from replay_resolver_service import ROOT, require


MODES = ('iterative', 'tls', 'https')
SOURCES = (
    'tools/reference/capture_original_do.py', 'tools/reference/compare_resolver_iterative.py',
    'tools/reference/compare_resolver_validation.py', 'tools/reference/policy_report_wire.py',
    'tools/reference/replay_daemon_dnssec.py', 'tools/reference/replay_resolver_service.py',
    'evidence/s05/resolver-iterative-inputs.json', 'evidence/s05/resolver-iterative-reference.json',
    'evidence/s05/resolver-validation-inputs.json', 'evidence/s05/resolver-validation-reference.json',
    'evidence/s00/review-2026-12-15/reproduction.json', 'evidence/s04/core-wire-reference.json',
)


def fixture(mode):
    name = 'iterative' if mode == 'iterative' else 'validation'
    return tuple(json.loads((ROOT / ('evidence/s05/resolver-' + name + '-' + kind + '.json')).read_bytes())
                 for kind in ('inputs', 'reference'))


def normalize(mode, index, root):
    spec, reference = fixture(mode)
    expected = reference['trials'][index]
    raw = [json.loads(line) for line in (root / 'reference.jsonl').read_text().splitlines()]
    header, *rows = raw
    require(len(rows) == 3 and header['scenario'] == expected['scenario'] and
            header['validation'] is expected['validation'] and header['culture'] == 'en-US' and
            header['observation_ms'] == spec['observation_ms'] and
            same_record(header['assemblies'], reference['provenance']['assemblies']),
            'original DO capture identity or loaded assemblies differ')
    trace = observations(root)
    if mode == 'iterative':
        require(same_record(trace, expected_peer(expected, spec)), 'original DO iterative peer path differs')
        peer = trace
        connections = None
    else:
        require(len(trace) == len(expected['peer']) and
                [row['type'] for row in trace] == [row['type'] for row in expected['peer']] and
                all(row['transport'] == ('dot' if mode == 'tls' else 'doh2') and
                    row['source'] == '127.0.0.1' and row['listener'] == '127.0.0.12:8854' and
                    row['sni'] == 'peer.lab.example.com' and
                    (row['alpn'] in (None, 'dot') if mode == 'tls' else row['alpn'] == 'h2') and
                    row['do'] is row['cd'] is expected['validation'] and
                    row['ecs_request'] is None and row['ecs_response'] is None for row in trace),
                'original DO encrypted peer type, flags or authentication differ')
        connections = len({row['connection'] for row in trace})
        require(connections >= 1, 'original DO encrypted connection observer missing')
        # This peer version does not emit encrypted question names or RD.
        peer = [{key: value for key, value in row.items() if key != 'connection'} for row in trace]
    replies = []
    for offset, (row, query, baseline) in enumerate(zip(rows, spec['queries'], expected['replies'], strict=True)):
        wire = bytes.fromhex(row['response_hex'])
        _, _, extra = record_sections(wire)
        require(len(extra) == 1 and extra[0].kind == 41, 'original DO response OPT missing')
        observed_do = bool(extra[0].ttl & 0x8000)
        actual = packet(row, query, offset, spec, reply_do=observed_do)
        require(same_record(actual, baseline) and row['peer_queries'] == len(trace),
                'original DO frozen client fields or warm peer work differ')
        actual['dnssec_ok'] = observed_do
        require(struct.unpack_from('!H', bytes.fromhex(row['query_hex']), 2)[0] ==
                (0x110 if query['cd'] else 0x100), 'original DO client query flags differ')
        replies.append(actual)
    return dict(mode=mode, index=index, scenario=expected['scenario'], validating=expected['validation'],
                process=header['process'], peer_process=json.loads((root / 'peer-process.json').read_bytes())['pid'],
                loaded_assemblies={row['identity'].split(', ', 1)[0]: row['sha256']
                                   for row in header['assemblies']},
                client_query_dnssec_ok=True,
                replies=replies, peer=peer, encrypted_connections=connections,
                encrypted_peer_names_observed=False if mode != 'iterative' else None,
                anchor_sha256=sha(root / 'bin/root-anchors.xml'),
                raw_sha256={name: sha(root / name) for name in ('reference.jsonl', 'trace')})


def worker(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [row.split(':', 1)[0].strip() for row in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'original DO capture requires a fresh loopback-only namespace')
    root = args.output
    spec, _ = fixture(args.mode)
    trial = spec['trials'][args.index]
    binary = root / 'bin'
    shutil.copytree(args.runner, binary)
    environment = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent),
                       DOTNET_CLI_HOME=str(root / 'cli'), DOTNET_NOLOGO='1',
                       DOTNET_CLI_TELEMETRY_OPTOUT='1', NO_PROXY='*')
    if args.mode == 'iterative':
        for octet in range(12, 16):
            subprocess.run(['ip', 'address', 'add', f'192.0.2.{octet}/32', 'dev', 'lo'],
                           check=True, capture_output=True)
        (binary / 'named.root').write_text('. 3600 IN NS a.root.test.\na.root.test. 3600 IN A 192.0.2.12\n')
        command = [str(args.peer), args.parent_netns, '--reference-iterative-peer', trial['scenario'],
                   str(binary / 'root-anchors.xml')]
        ready = binary / 'root-anchors.xml'
    else:
        environment.update(certificates(root))
        environment.update(DOTNET_ROOT=str(args.dotnet.parent), DOTNET_CLI_HOME=str(root / 'cli'),
                           DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1', NO_PROXY='*')
        spec['transport'] = args.mode
        spec['peer'] = ('peer.lab.example.com:8854 (127.0.0.12:8854)' if args.mode == 'tls' else
                        'https://peer.lab.example.com:8854/dns-query (127.0.0.12)')
        command = [str(args.peer), args.parent_netns, '--daemon-peer', args.mode, trial['scenario'], str(root)]
        ready = root / 'key'
    (root / 'inputs.json').write_text(json.dumps(spec, indent=2) + '\n')
    config = root / 'config'
    config.mkdir()
    with (root / 'trace').open('wb') as trace, (root / 'peer.stderr').open('wb') as error:
        with subprocess.Popen(command, stdout=trace, stderr=error) as peer:
            try:
                (root / 'peer-process.json').write_text(json.dumps(dict(pid=peer.pid)))
                wait_file(ready, peer)
                if args.mode != 'iterative':
                    shutil.copyfile(root / 'root-anchors.xml', binary / 'root-anchors.xml')
                command = [str(args.dotnet), str(binary / 'ResolverValidation.dll'), args.parent_netns,
                           str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                           str(ROOT / 'evidence/s04/core-wire-reference.json'), str(root / 'inputs.json'),
                           str(args.index), str(config), str(root / 'trace')]
                with (root / 'reference.jsonl').open('wb') as output, (root / 'reference.stderr').open('wb') as error:
                    subprocess.run(command, env=environment, stdout=output, stderr=error, check=True, timeout=18)
                require(peer.poll() is None, 'original DO signing peer exited')
            finally:
                peer.terminate()
                peer.wait(timeout=4)
    require(not (root / 'peer.stderr').read_bytes() and not (root / 'reference.stderr').read_bytes(),
            'original DO capture emitted an error')
    (root / 'normalized.json').write_text(json.dumps(normalize(args.mode, args.index, root), indent=2) + '\n')


def capture(args):
    args.output.mkdir(parents=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    sources = list(SOURCES) + subprocess.check_output(['git', 'ls-files', 'tools/reference/ResolverValidation'],
                                                      cwd=ROOT, text=True).splitlines()
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *sources], cwd=ROOT),
            'commit the original DO collector before capture')
    baseline = json.loads((ROOT / 'evidence/s05/pq-dnssec-policy-68700e9.json').read_bytes())['runs'][0]
    require(sha(args.peer) == baseline['peer_binary_sha256'], 'original DO peer build is not qualified')
    environment = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent),
                       DOTNET_CLI_HOME=str(args.output / 'cli'), DOTNET_NOLOGO='1',
                       DOTNET_CLI_TELEMETRY_OPTOUT='1')
    command = [str(args.dotnet), 'build', 'tools/reference/ResolverValidation/ResolverValidation.csproj',
               '-c', 'Release', '-p:RestoreLockedMode=true', '-p:Deterministic=true',
               '-p:EnableSourceLink=false', '-p:ReferenceBin=' + str(args.reference_bin),
               '-o', str(args.output / 'bin')]
    with (args.output / 'build.log').open('wb') as log:
        subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=180)
    results = []
    parent = os.readlink('/proc/self/ns/net')
    for mode in args.mode or MODES:
        spec, _ = fixture(mode)
        for repeat in ('a', 'b'):
            for index in range(len(spec['trials'])):
                folder = args.output / (mode + '-' + repeat + '-' + str(index))
                folder.mkdir()
                command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                           'ip link set lo up\nexec "$@"', 'original-do', sys.executable, '-B',
                           str(Path(__file__)), 'trial', '--dotnet', str(args.dotnet), '--peer', str(args.peer),
                           '--runner', str(args.output / 'bin'), '--parent-netns', parent,
                           '--mode', mode, '--index', str(index), '--output', str(folder)]
                with (folder / 'worker.log').open('wb') as log:
                    subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                                   check=True, timeout=25)
                row = json.loads((folder / 'normalized.json').read_bytes())
                row['repeat'] = repeat
                results.append(row)
                print(mode, repeat, index, 'verified', flush=True)
    record = dict(schema=1, case_ids=sorted({fixture(mode)[0]['case'] for mode in args.mode or MODES}),
                  source_commit=commit, source_sha256={path: sha(ROOT / path) for path in sources},
                  peer_sha256=sha(args.peer), runner_sha256=sha(args.output / 'bin/ResolverValidation.dll'),
                  sdk=subprocess.check_output([str(args.dotnet), '--version'], env=environment, text=True).strip(),
                  modes=list(args.mode or MODES), results=results)
    (args.output / 'normalized.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'normalized.json', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='operation', required=True)
    parent = subparsers.add_parser('capture')
    child = subparsers.add_parser('trial')
    for sub in (parent, child):
        for name in ('dotnet', 'peer', 'output'):
            sub.add_argument('--' + name, type=Path, required=True)
    parent.add_argument('--reference-bin', type=Path, required=True)
    parent.add_argument('--mode', action='append', choices=MODES)
    child.add_argument('--runner', type=Path, required=True)
    child.add_argument('--mode', choices=MODES, required=True)
    child.add_argument('--index', type=int, required=True)
    child.add_argument('--parent-netns', required=True)
    args = parser.parse_args()
    (capture if args.operation == 'capture' else worker)(args)
