"""Capture padded peer replies and cache records using the pinned Technitium server."""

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


ROOT = Path(__file__).resolve().parents[2]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def options(wire, name, require_opt=False):
    answers, authorities, additional = record_sections(wire)
    require(not authorities and len(answers) == 1 and answers[0].owner == name and
            answers[0].kind == 1 and answers[0].dns_class == 1 and
            59 <= answers[0].ttl <= 60 and answers[0].data == bytes([192, 0, 2, 45]),
            'padding A answer differs')
    require(len(additional) <= 1, 'padding OPT count differs')
    require(not require_opt or len(additional) == 1, 'padding client OPT missing')
    padding = None
    if additional:
        opt, = additional
        require(opt.kind == 41 and opt.dns_class == 1232 and opt.ttl == 0, 'padding OPT metadata differs')
        data = opt.data
        while data:
            require(len(data) >= 4, 'padding option header truncated')
            code, length = struct.unpack_from('!HH', data)
            require(code == 12 and padding is None and len(data) >= length + 4 and
                    data[4:4 + length] == bytes(length), 'padding option differs')
            padding = length
            data = data[4 + length:]
    return padding, answers[0].ttl


def normalize(path, spec, trial, mode):
    rows = []
    for line in path.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    headers = [row for row in rows if isinstance(row, dict) and 'process' in row and 'assemblies' in row]
    observations = [row for row in rows if isinstance(row, dict) and 'peer_requests' in row]
    caches = [row['padding_cache'] for row in rows if isinstance(row, dict) and 'padding_cache' in row]
    require(len(headers) == len(observations) == len(caches) == 1, 'padding capture observation missing')
    header, observed, cache = headers[0], observations[0], caches[0]
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']}
    require(loaded == expected_assemblies() and len(header['assemblies']) == 4 and
            header['runtime'] == '10.0.16' and header['culture'] == 'en-US' and
            header['case_id'] == spec['case_id'] == 'S05-FORWARD-004' and
            header['host'] == 'localhost' and header['scenario'] == trial['scenario'],
            'padding pinned assembly or capture identity differs')
    require(observed['peer_request_count'] == len(observed['peer_requests']) == 1 and
            len(observed['replies']) == len(cache) == 2, 'padding cold/warm work differs')
    peer, = observed['peer_requests']
    query, reply = bytes.fromhex(peer['query_hex']), bytes.fromhex(peer['response_hex'])
    name, end = read_name(query, 12)
    require(name == spec['name'] and query[:2] == reply[:2] and len(query) == 56 and
            query[2:12] == bytes.fromhex('01000001000000000001') and
            query[end:end + 4] == b'\x00\x01\x00\x01' and
            query[end + 4:] == bytes.fromhex('00002904d0000000000000') and
            reply[2:4] == bytes.fromhex('8180'), 'padding peer question or response differs')
    peer_padding, peer_ttl = options(reply, name)
    require((peer_padding is not None) is trial['pad_peer_response'] and
            (not trial['pad_peer_response'] or peer_padding == 31), 'padding peer positive control missing')
    replies = []
    for index, row in enumerate(observed['replies']):
        wire = bytes.fromhex(row['wire_hex'])
        phase = 'cold' if index == 0 else 'warm'
        client_name, _ = read_name(wire, 12)
        require(int.from_bytes(wire[:2], 'big') == trial['query_id'] + index == row['id'] and
                wire[2:4] == bytes.fromhex('8180') and client_name == name and row['phase'] == phase and
                row['rcode'] == 0 and row['address'] == '192.0.2.45' and
                row['ad'] is False and row['cd'] is False and row['ra'] is True and row['ede'] == [],
                'padding client answer or flags differ')
        padding, ttl = options(wire, name, require_opt=True)
        require(row['ttl'] == ttl, 'padding typed TTL differs from wire')
        if not trial['pad_peer_response']:
            require(padding is None, 'unpadded control acquired padding')
        snapshot = cache[index]
        require(snapshot['phase'] == phase and len(snapshot['records']) == 1,
                'padding direct cache observation missing')
        cached, = snapshot['records']
        require(cached['name'].rstrip('.') == name and cached['type'] == 1 and
                cached['address'] == '192.0.2.45' and 59 <= cached['ttl'] <= 60,
                'padding direct cache A record differs')
        replies.append(dict(phase=phase, id=row['id'], ttl=ttl, padding_bytes=padding,
                            wire_bytes=len(wire), address='192.0.2.45', rcode=0, ad=False, cd=False,
                            wire_edns_size=1232, cached_ttl=cached['ttl'], cached_types=[1]))
    require(len(observed['routes']) == 2 and all(
        row['client'] == '127.0.0.31' and row['shadow'] == '127.0.0.31/32' and
        row['public_ecs'] is False and len(row['routes']) == 1 and
        row['routes'][0]['protocol'] == ('Tls' if mode == 'dot' else 'Https') and
        row['routes'][0]['validation'] is False for row in observed['routes']),
        'padding selected route differs')
    if mode == 'dot':
        require(peer['tls_protocol'] in ('Tls12', 'Tls13') and
                'authenticated' in observed['handshakes'] and
                observed['client_hellos'] and all(hello == dict(server_name='localhost')
                                                for hello in observed['client_hellos']),
                'padding authenticated DoT observer missing')
    else:
        require(header['protocol'] == 'http2' and peer['http_version'] == 'HTTP/2' and
                peer['method'] == 'POST' and peer['path'] == '/dns-query' and
                peer['http_status'] == 200 and peer['content_type'] == 'application/dns-message' and
                peer['response_content_type'] == 'application/dns-message',
                'padding HTTP/2 observer missing')
    return dict(process=header['process'], mode=mode, padded_peer=trial['pad_peer_response'],
                peer_queries=1, peer_query_bytes=len(query), peer_reply_bytes=len(reply),
                peer_padding_bytes=peer_padding, peer_ttl=peer_ttl, replies=replies,
                dot_connections=(observed['handshakes'].count('authenticated') if mode == 'dot' else None),
                loaded_assemblies=loaded, raw_sha256=sha(path))


def capture(args):
    args.output.mkdir(parents=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    sources = subprocess.check_output(['git', 'ls-files', 'tools/reference/ResolverViews',
        'tools/reference/ResolverReply/ResolverEcsUnsolicitedQuic.cs'], cwd=ROOT, text=True).splitlines()
    sources += ['tools/reference/capture_encrypted_padding.py',
                'evidence/s05/resolver-dot-padding-inputs.json', 'evidence/s05/resolver-doh-padding-inputs.json']
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *sources], cwd=ROOT),
            'commit the padding collector and fixtures before capture')
    environment = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent),
        DOTNET_CLI_HOME=str(args.output / 'cli'), DOTNET_NOLOGO='1',
        DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false')
    binary = args.output / 'bin'
    command = [str(args.dotnet), 'build', 'tools/reference/ResolverViews/ResolverViews.csproj',
               '-c', 'Release', '-p:RestoreLockedMode=true', '-p:Deterministic=true',
               '-p:EnableSourceLink=false', '-p:ReferenceBin=' + str(args.reference_bin),
               '-p:AppBin=' + str(args.app_bin), '-o', str(binary)]
    with (args.output / 'build.log').open('wb') as log:
        subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=180)
    certificate, key = args.output / 'cert.pem', args.output / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=localhost',
        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
        '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
        '-keyout', str(key), '-out', str(certificate)], check=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    trust = args.output / 'trust'
    trust.mkdir()
    environment.update(SSL_CERT_FILE=str(certificate), SSL_CERT_DIR=str(trust))
    results = []
    parent = os.readlink('/proc/self/ns/net')
    app_sha = sha(args.app_bin / 'AdvancedForwardingApp.dll')
    require(app_sha == expected_assemblies()['AdvancedForwardingApp'], 'padding app is not pinned')
    for mode in ('dot', 'doh'):
        inputs = ROOT / ('evidence/s05/resolver-' + mode + '-padding-inputs.json')
        spec = json.loads(inputs.read_bytes())
        for repeat in ('a', 'b'):
            for index, trial in enumerate(spec['trials']):
                folder = args.output / (mode + '-' + repeat + '-' + str(index))
                folder.mkdir()
                subprocess.run(['openssl', 'pkcs12', '-export', '-in', str(certificate), '-inkey', str(key),
                    '-out', str(folder / 'server.pfx'), '-passout', 'pass:disposable'], check=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                    'ip link set lo up\nexec "$@"', 'padding', str(args.dotnet), str(binary / 'ResolverViews.dll'),
                    parent, str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                    str(ROOT / 'evidence/s04/core-wire-reference.json'), str(inputs), str(index), app_sha,
                    str(folder), '--' + mode + '-forwarding']
                with (folder / 'reference.jsonl').open('wb') as output, (folder / 'stderr.log').open('wb') as error:
                    subprocess.run(command, cwd=ROOT, env=environment, stdout=output, stderr=error,
                                   check=True, timeout=25)
                result = normalize(folder / 'reference.jsonl', spec, trial, mode)
                result.update(repeat=repeat)
                results.append(result)
                print(mode, repeat, index, 'captured', flush=True)
    require(len({result['process'] for result in results}) == 8 and
            all(type(result['process']) is int and result['process'] > 0 for result in results),
            'padding process reused across captures')
    def semantic(result):
        row = {key: value for key, value in result.items() if key not in ('process', 'raw_sha256', 'repeat')}
        row['replies'] = [{key: value for key, value in reply.items() if key not in ('ttl', 'cached_ttl')}
                          for reply in row['replies']]
        return row
    for mode in ('dot', 'doh'):
        for padded in (False, True):
            pair = [result for result in results if result['mode'] == mode and result['padded_peer'] is padded]
            require(len(pair) == 2 and semantic(pair[0]) == semantic(pair[1]),
                    'independent padded-response captures differ')
    record = dict(schema=1, case='S05-FORWARD-004', source_commit=commit,
                  source_sha256={path: sha(ROOT / path) for path in sources},
                  runner_sha256=sha(binary / 'ResolverViews.dll'), results=results)
    (args.output / 'normalized.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'normalized.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('dotnet', 'reference-bin', 'app-bin', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    capture(parser.parse_args())
