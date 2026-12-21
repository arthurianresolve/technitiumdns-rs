"""Compare authenticated HTTP/2 captures to the signed ECS schedules."""

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from compare_policy_lists import require
from compare_pq_policy import verify_current_peer_tree
from compare_resolver_ecs_wire import ecs_option, question_wire
from runtime_source import validate_runtime_source


BASE = Path(__file__).resolve().parents[2] / 'evidence/s05'
ROOT = BASE.parents[1]
INPUT = BASE / 'resolver-validation-ecs-inputs.json'
INPUT6 = BASE / 'resolver-validation-ecs-v6-inputs.json'
ORIGINAL = BASE / 'resolver-validation-ecs-reference.json'
RUST = BASE / 'resolver-validation-ecs-native-candidate-a.json'
HOST = 'peer.lab.example.com'
CLIENT_FIELDS = ('id', 'phase', 'cd', 'ad', 'rcode', 'answers', 'reply_ecs', 'addresses',
                 'signatures', 'ede', 'peer_queries')
PEER_FIELDS = ('type', 'source', 'cd', 'do', 'ecs_request', 'ecs_response')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def observation_digest(replies, peer):
    data = json.dumps([replies, peer], sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(data).hexdigest()


def peer_socket(events):
    sockets = {(event['source'], event['listener']) for event in events}
    require(len(sockets) == 1, 'signed DoH exchange used unexpected peer sockets')
    source, listener = sockets.pop()
    return dict(source=source, listener=listener)


def client_query(spec, index):
    query = spec['queries'][index]
    subnet = query['client_ecs']
    option = ecs_option(ipaddress.ip_address(subnet['address']), subnet['source'], 0)
    flags = 0x0110 if query['cd'] else 0x0100
    return (struct.pack('!6H', spec['first_id'] + index, flags, 1, 0, 0, 1)
            + question_wire(spec['name'])
            + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, len(option)) + option)


def ecs_fixtures(family):
    require(family in (4, 6), 'unexpected ECS family')
    original, candidate = [json.loads(p.read_bytes()) for p in (ORIGINAL, RUST)]
    v4 = json.loads(INPUT.read_bytes())
    for trial in original['trials']:
        for index, row in enumerate(trial['replies']):
            require(client_query(v4, index).hex() == row['query_hex'], 'frozen IPv4 query differs')
    if family == 4:
        return v4, original, candidate, (INPUT, ORIGINAL, RUST)

    # Reuse the reviewed A, signature, validation, and peer-work expectations.
    # Only the client subnet and its wire family change between schedules.
    spec = json.loads(INPUT6.read_bytes())
    require(spec['ecs_family'] == family and spec['max_source'] == 56, 'IPv6 cap differs')
    networks = {}
    for before, after in zip(v4['queries'], spec['queries'], strict=True):
        require((before['phase'], before['cd']) == (after['phase'], after['cd']), 'IPv6 schedule differs')
        v4net = ipaddress.ip_network((before['client_ecs']['address'], v4['max_source']), strict=False)
        v6net = ipaddress.ip_network((after['client_ecs']['address'], spec['max_source']), strict=False)
        require(v6net.version == 6 and after['client_ecs']['source'] == 128, 'expected IPv6 host source')
        require(networks.setdefault(str(v4net.network_address), str(v6net.network_address))
                == str(v6net.network_address), 'covered IPv6 sources span capped networks')
    require(len(set(networks.values())) == len(networks) == 2, 'expected two disjoint IPv6 networks')
    for report in (original, candidate):
        for trial in report['trials']:
            for index, (row, query) in enumerate(zip(trial['replies'], spec['queries'], strict=True)):
                address = ipaddress.ip_address(query['client_ecs']['address'])
                width = {v4['max_source']: spec['max_source'], 32: 128}
                prefix = width[row['reply_ecs']['source']]
                response_net = ipaddress.ip_network((address, prefix), strict=False)
                row['reply_ecs'] = dict(address=str(response_net.network_address), source=prefix,
                                        scope=spec['max_source'])
                if 'cache_lookup' in row:
                    row['cache_lookup'].update(ecs_source=128, ecs_scope=spec['max_source'])
                if 'query_hex' in row:
                    row['query_hex'] = client_query(spec, index).hex()
            for event in trial['peer']:
                for key in ('ecs_request', 'ecs_response'):
                    subnet = event[key]
                    if subnet is not None:
                        subnet.update(address=networks[subnet['address']], source=spec['max_source'],
                                      scope=spec['max_source'] if key == 'ecs_response' else 0)
    return spec, original, candidate, (INPUT, INPUT6, ORIGINAL, RUST)


V6_SOURCE = '2001:db8::22'


def fixtures(family, transport_family=4):
    spec, original, candidate, inputs = ecs_fixtures(family)
    require(transport_family in (4, 6), 'unexpected upstream socket family')
    if transport_family == 6:
        spec['peer'] = '[::1]:8854'
        for report, source in ((original, '::1'), (candidate, V6_SOURCE)):
            for trial in report['trials']:
                for event in trial['peer']:
                    event['source'] = source
    return spec, original, candidate, inputs


def verify(record, *, require_current=True):
    spec, original, candidate, inputs = fixtures(record.get('ecs_family', 4), record.get('transport_family', 4))
    commit = record['source_commit']
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    for path, oid in record['source_trees'].items():
        require(oid == subprocess.check_output(['git', 'rev-parse', f'{commit}:{path}'],
                                               cwd=ROOT, text=True).strip(), 'capture source differs')
    require(set(record['source_trees']) == {'tools/reference', 'tools/resolver-spike'}
            and record['case'] == spec['case'] and record['crypto_version'] == '43.0.0'
            and record['fixture_sha256'] == {p.name: sha(p) for p in inputs}
            and set(record['binary_sha256']) == {'daemon', 'peer', 'runner'}
            and all(len(bytes.fromhex(d)) == 32 for d in record['binary_sha256'].values()),
            'capture provenance differs')
    if require_current:
        verify_current_peer_tree(ROOT, record['source_trees']['tools/resolver-spike'])
    pairs = record['captures']
    require(len(pairs) == 2 and all(isinstance(pair.get('namespace'), str)
            and re.fullmatch(r'net:\[[0-9]+\]', pair['namespace']) for pair in pairs)
            and pairs[0]['namespace'] != pairs[1]['namespace'],
            'expected two isolated namespaces')
    pids, anchors = set(), set()
    for capture in pairs:
        require(len(capture['runs']) == 4, 'expected four trials per capture')
        for index, row in enumerate(capture['runs']):
            impl, baseline = ('original', original) if index < 2 else ('rust', candidate)
            expected = baseline['trials'][index % 2]
            fields = (*CLIENT_FIELDS, 'cache_lookup') if impl == 'original' else CLIENT_FIELDS
            replies = [{k: reply[k] for k in fields} for reply in expected['replies']]
            peer = [dict({k: event[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                         sni=HOST, listener=spec['peer']) for event in expected['peer']]
            require(row['implementation'] == impl and row['scenario'] == expected['scenario']
                    and row['observation_sha256'] == observation_digest(replies, peer),
                    'signed DoH client or peer observations differ')
            if 'transport_family' in record:
                require(row.get('peer_socket') == peer_socket(peer), 'signed DoH socket observation differs')
            require(len(bytes.fromhex(row['anchor_sha256'])) == 32, 'invalid anchor digest')
            anchors.add(row['anchor_sha256'])
            pids.update([row['pid'], row['peer_pid']])
    require(len(anchors) == 8 and len(pids) == 16 and all(type(p) is int and p > 0 for p in pids),
            'process or anchor reused')


def combine(paths):
    captures = [json.loads(Path(path).read_bytes()) for path in paths]
    runs = []
    for capture in captures:
        trials = capture.pop('runs')
        for row in trials:
            peer = row.pop('peer')
            if 'transport_family' in capture:
                row['peer_socket'] = peer_socket(peer)
            row['observation_sha256'] = observation_digest(row.pop('replies'), peer)
        runs.append(dict(namespace=capture.pop('namespace'), runs=trials))
    require(captures[0] == captures[1], 'capture sources or binaries differ between runs')
    result = dict(captures[0], captures=runs)
    verify(result)
    return result


if __name__ == '__main__':
    print(json.dumps(combine(sys.argv[1:]), indent=2))
