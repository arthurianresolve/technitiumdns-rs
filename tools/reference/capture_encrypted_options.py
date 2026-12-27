"""Paired, isolated S05-POS-EDE-ADMISSION captures with the pinned encrypted peers."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from compare_resolver_views import expected_assemblies
from policy_report_wire import record_sections, read_name
from replay_resolver_service import require
import s03_ede_options as baseline

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / 'evidence/s05/encrypted-options/cases.json'
CASE_ID = 'S05-POS-EDE-ADMISSION'
MODES = ('dot', 'doh')
REPEATS = ('a', 'b')
MANIFEST = 'evidence/s00/review-2026-12-15/reproduction.json'
COMMON = 'evidence/s04/core-wire-reference.json'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def encode(options):
    return b''.join(struct.pack('!HH', code, len(data)) + bytes(data) for code, data in options)


def inputs():
    cases = json.loads(CASES.read_bytes())
    require([case['id'] for case in cases] == [
        *baseline.CASES, 'valid-short', 'valid-other-short', 'ordered', 'neutral'],
        'EDE cases missing, repeated or reordered')
    for case in cases:
        key = case['id']
        options = case['options']
        if key in baseline.CASES:
            require(encode(options) == baseline.CASES[key] and
                    encode(case['survivors']) == baseline.RETAINED[key], 'archived EDE inputs differ')
        require(case['survivors'] == [[k, v] for k, v in options if k != 15 or len(v) >= 2]
                and case['diagnostics'] == [v for k, v in options if k == 15 and len(v) >= 2],
                'ordered EDE expectations differ')
    return cases


def fixture(mode):
    base = json.loads((ROOT / f'evidence/s05/resolver-{mode}-padding-inputs.json').read_bytes())
    trial = base['trials'][0]
    return dict(base, case_id=CASE_ID, trials=[
        dict(trial, query_id=trial['query_id'] + 2 * i, reply_options_hex=encode(case['options']).hex())
        for i, case in enumerate(inputs())])


def check_peer(peer, mode, question, payload, first):
    query, reply = (bytes.fromhex(peer[k]) for k in ('query_hex', 'response_hex'))
    opt = bytes.fromhex('00002904d000000000')
    header = bytes.fromhex('010000010000000000') + bytes([int(first)])
    require(query[2:] == header + question + (opt + bytes(2) if first else b''),
            'peer query or retry changed')
    require(reply == query[:2] + bytes.fromhex('81800001000100000001') + question
            + bytes.fromhex('c00c000100010000003c0004c000022d')
            + opt + struct.pack('!H', len(payload)) + payload, 'peer reply or injected options differ')
    if mode == 'dot':
        require(peer['tls_protocol'] in ('Tls12', 'Tls13'), 'unauthenticated DoT query')
    else:
        require(peer['http_version'] == 'HTTP/2' and peer['method'] == 'POST'
                and peer['path'] == '/dns-query' and peer['http_status'] == 200
                and peer['content_type'] == peer['response_content_type'] == 'application/dns-message',
                'HTTP/2 peer metadata differs')


def expected(case, mode, name, cold):
    if case == 'valid':
        target = 'localhost:53054' if mode == 'dot' else 'https://localhost:53054/dns-query'
        text = f'{name} was blocked by {target} (127.0.0.1)'
        return 0, [(15, None), (35, text)], f'BlockedCache: NoError; Blocked, BlockedByUpstreamDnsServer: {text}'
    if case in ('other', 'neutral'):
        return 0, [(0, 'ok')] if case == 'neutral' and cold else [], '192.0.2.45'
    text = f'IO error for {name}. A IN: Unable to read beyond the end of the stream.'
    return 2, [(23, text), (13, f'{name}. A IN')], f'FailureCache: ServerFailure; NetworkError: {text}'


def check_client(row, cache, name, phase, ident, result, requests):
    code, errors, data = result
    wire = bytes.fromhex(row['wire_hex'])
    owner, end = read_name(wire, 12)
    answers, auth, opt = record_sections(wire)
    require(row['phase'] == cache['phase'] == phase and row['id'] == ident
            and wire[:6] == struct.pack('!HHH', ident, 0x8180 | code, 1)
            and owner == name and wire[end:end + 4] == bytes.fromhex('00010001')
            and row['rcode'] == code and row['ad'] is False and row['cd'] is False and row['ra'] is True
            and not auth and len(opt) == 1 and len(answers) == int(code == 0),
            'uncorrelated or unexpected client response')
    ede = encode([(15, struct.pack('!H', k) + (text or '').encode()) for k, text in errors])
    require(opt[0][:5] == ('', 41, 1232, 0, ede)
            and row['ede'] == [dict(code=k, text=v) for k, v in errors], 'client diagnostic differs')
    if code == 0:
        require(answers[0][:5] == (name, 1, 1, row['ttl'], bytes([192, 0, 2, 45]))
                and 59 <= row['ttl'] <= 60 and row['address'] == '192.0.2.45', 'client A differs')
    else:
        require(row['ttl'] is None and row['address'] is None, 'unexpected failure answer')
    require(cache['peer_requests'] == requests and len(cache['records']) == 1, 'peer work or cache differs')
    record, = cache['records']
    ttl = 10 if code else 60
    require(record == dict(name=name, type=1, data=data, ttl=record['ttl'],
                           address=data if data == '192.0.2.45' else None)
            and ttl - 1 <= record['ttl'] <= ttl, 'direct cache record differs')
    return dict(rcode=code, ttl=row['ttl'], ede=[k for k, _ in errors], cached_ttl=record['ttl'],
                cache=data.partition(':')[0] if ':' in data else 'A')


def normalize(path, mode, index):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.startswith('{')]
    require(len(rows) == 3, 'missing or duplicated capture record')
    header, observed, snapshots = rows
    spec, case = fixture(mode), inputs()[index]
    name, trial = spec['name'], spec['trials'][index]
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256'] for item in header['assemblies']}
    require(loaded == expected_assemblies() and len(header['assemblies']) == 4
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['case_id'] == CASE_ID and header['host'] == 'localhost'
            and header['scenario'] == trial['scenario'] and header['quiet_ms'] == 100,
            'original assembly or capture identity differs')
    question = b''.join(bytes([len(s)]) + s.encode() for s in name.split('.')) + bytes.fromhex('0000010001')
    requests = 1 if case['id'] in ('valid', 'other', 'neutral') else 2
    require(observed['peer_request_count'] == len(observed['peer_requests']) == requests
            and len(observed['replies']) == len(snapshots['padding_cache']) == len(observed['routes']) == 2,
            'unexpected number of peer, client, route or cache records')
    if mode == 'dot':
        require(observed['handshakes'] == ['authenticated'] * requests and
                observed['client_hellos'] == [dict(server_name='localhost')] * requests,
                'DoT authentication or SNI differs')
    for i, peer in enumerate(observed['peer_requests']):
        check_peer(peer, mode, question, encode(case['options']), i == 0)
    replies = []
    for i, phase in enumerate(('cold', 'warm')):
        route = observed['routes'][i]
        require(route == dict(client='127.0.0.31', shadow='127.0.0.31/32', public_ecs=False,
                              routes=[dict(protocol='Tls' if mode == 'dot' else 'Https',
                                           endpoint=header['endpoint'], validation=False)]),
                'selected route differs')
        result = expected(case['id'], mode, name, i == 0)
        replies.append(check_client(observed['replies'][i], snapshots['padding_cache'][i], name,
                                    phase, trial['query_id'] + i, result, requests))
    return dict(process=header['process'], raw_sha256=sha(path), mode=mode, case=case['id'],
                peer_work=[requests, 0], replies=replies)


def run_peer(folder, dotnet, binary, env, inputs_file, mode, index):
    folder.mkdir()
    subprocess.run(['openssl', 'pkcs12', '-export', '-in', env['SSL_CERT_FILE'], '-inkey',
                    folder.parent / 'key.pem', '-out', folder / 'server.pfx', '-passout', 'pass:disposable'],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    command = ['unshare', '-Urn', 'sh', '-ec', 'ip link set lo up; exec "$@"', 'peer',
               dotnet, binary, os.readlink('/proc/self/ns/net'), ROOT / MANIFEST, ROOT / COMMON,
               inputs_file, str(index), expected_assemblies()['AdvancedForwardingApp'], folder,
               f'--{mode}-forwarding']
    # Kestrel uses its working directory as the content root. Keep the runner
    # isolated from repository contents, local configuration and file watchers.
    with (folder / 'out').open('wb') as stdout, (folder / 'err').open('wb') as stderr:
        subprocess.run(command, cwd=folder, env=env, stdout=stdout, stderr=stderr, timeout=25, check=True)


def capture(args):
    from capture_encrypted_padding import normalize as padding
    output = args.output.resolve()
    dotnet = args.dotnet.resolve()
    binary = output / 'bin/ResolverViews.dll'
    env = dict(os.environ, DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(output / 'cli'),
               DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false',
               DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true')
    if not args.replay:
        output.mkdir(parents=True)
        require(sha(args.app_bin / 'AdvancedForwardingApp.dll') == expected_assemblies()['AdvancedForwardingApp'],
                'unrecognized Advanced Forwarding app')
        require(subprocess.check_output([dotnet, '--version'], env=env, text=True).strip() == '10.0.405',
                'unexpected reference SDK')
        with (output / 'build.log').open('wb') as log:
            subprocess.run([dotnet, 'build', 'tools/reference/ResolverViews/ResolverViews.csproj',
                            '-c', 'Release', '-p:RestoreLockedMode=true', '-p:Deterministic=true',
                            '-p:EnableSourceLink=false', f'-p:ReferenceBin={args.reference_bin.resolve()}',
                            f'-p:AppBin={args.app_bin.resolve()}', '-o', binary.parent],
                           cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
        require(not (binary.parent / 'Microsoft.Bcl.Cryptography.dll').exists(), 'unexpected reference dependency')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext',
                        'subjectAltName=DNS:localhost,IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE',
                        '-addext', 'extendedKeyUsage=serverAuth', '-keyout', output / 'key.pem',
                        '-out', output / 'cert.pem'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (output / 'trust').mkdir()
    env.update(SSL_CERT_FILE=str(output / 'cert.pem'), SSL_CERT_DIR=str(output / 'trust'))
    rows, controls = [], []
    for mode in MODES:
        path = output / f'{mode}.json'
        if not args.replay:
            path.write_text(json.dumps(fixture(mode)))
        require(json.loads(path.read_bytes()) == fixture(mode), 'encrypted option input changed')
        original = ROOT / f'evidence/s05/resolver-{mode}-padding-inputs.json'
        spec = json.loads(original.read_bytes())
        for repeat in REPEATS:
            for index, trial in enumerate(spec['trials']):
                folder = output / f'padding-{mode}-{repeat}-{index}'
                if not args.replay:
                    run_peer(folder, dotnet, binary, env, original, mode, index)
                check = padding(folder / 'out', spec, trial, mode)
                require(all(row['padding_bytes'] is None for row in check['replies']), 'reply acquired padding')
                controls.append(dict(mode=mode, repeat=repeat, padded=trial['pad_peer_response'],
                                     process=check['process'], raw_sha256=check['raw_sha256']))
            for index in range(len(inputs())):
                folder = output / f'{mode}-{repeat}-{index}'
                if not args.replay:
                    run_peer(folder, dotnet, binary, env, path, mode, index)
                rows.append(dict(normalize(folder / 'out', mode, index), repeat=repeat))
            print(mode, repeat, 'verified', flush=True)
    require(len({row['process'] for row in rows + controls}) == len(rows) + len(controls),
            'reference process reused')
    paths = subprocess.check_output(['git', 'ls-files', 'tools/reference/ResolverViews',
                                     'tools/reference/ResolverReply/ResolverEcsUnsolicitedQuic.cs'],
                                    cwd=ROOT, text=True).splitlines()
    paths.extend([MANIFEST, COMMON, str(CASES.relative_to(ROOT)), 'tools/reference/capture_encrypted_options.py',
                  'tools/reference/capture_encrypted_padding.py', 'tools/reference/s03_ede_options.py',
                  'tools/reference/policy_report_wire.py', 'tools/reference/compare_resolver_views.py',
                  'tools/reference/replay_resolver_service.py',
                  *(f'evidence/s05/resolver-{mode}-padding-inputs.json' for mode in MODES)])
    report = dict(schema=1, case=CASE_ID, sdk='10.0.405', runtime='10.0.16', culture='en-US',
                  sources={name: sha(ROOT / name) for name in paths}, runner_sha256=sha(binary),
                  assemblies=expected_assemblies(), padding_controls=controls, results=rows)
    encoded = json.dumps(report, indent=2) + '\n'
    if args.replay:
        require((output / 'report.json').read_text() == encoded, 'encrypted option replay changed')
    else:
        (output / 'report.json').write_text(encoded)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--dotnet', type=Path, default=ROOT / '.reference/dotnet/dotnet')
    parser.add_argument('--reference-bin', type=Path, default=ROOT / '.reference/DnsServer/DnsServerCore/bin/Release')
    parser.add_argument('--app-bin', type=Path)
    options = parser.parse_args()
    if not options.replay and options.app_bin is None:
        parser.error('capture requires --app-bin with the pinned AdvancedForwardingApp assembly')
    capture(options)
