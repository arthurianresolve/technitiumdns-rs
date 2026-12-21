"""Replay the original S05-ECS-001 cold and warm DoT inputs on the Rust daemon."""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_ecs_cap_wire import packet
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections
from replay_native_multi_ede_bound import read_frame, write_frame
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, quiet
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]


def replay(spec, original):
    with tempfile.TemporaryDirectory() as folder, socket.socket() as listener:
        cert = Path(folder) / 'cert.pem'
        key = Path(folder) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-addext', 'basicConstraints=critical,CA:FALSE', '-addext',
                        'extendedKeyUsage=serverAuth', '-keyout', str(key), '-out', str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        names = []
        context.set_servername_callback(lambda _, name, __: names.append(name))
        listener.bind(('127.0.0.11', 0))
        listener.listen()
        listener.settimeout(4)
        target = dict(mode='tls', address=f'127.0.0.11:{listener.getsockname()[1]}',
                      tls_name='localhost', validate=False, ecs=True)
        question = question_wire(spec['name'])
        network = ipaddress.ip_address(spec['ecs_address'])
        prefix, scope = spec['ecs_source'], spec['ecs_scope']
        def opt(ecs):
            return struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(ecs)) + ecs
        processes = []
        with daemon(None, views=[dict(clients='127.0.0.0/8', default=target)], processes=processes,
                    environment=dict(os.environ, SSL_CERT_FILE=str(cert), SSL_CERT_DIR=folder),
                    max_ecs_v4=prefix) as (_, dns), channel('127.0.0.31') as client:
            client.connect(dns)
            requests = [struct.pack('!6H', spec['first_id'] + i, 0x0100, 1, 0, 0, 1) + question
                        + opt(ecs_option(ipaddress.ip_address(addr), 32, 0))
                        for i, addr in enumerate(spec['client_addresses'])]
            client.send(requests[0])
            conn, remote = listener.accept()
            with conn:
                conn.settimeout(4)
                with context.wrap_socket(conn, server_side=True) as tls:
                    query = read_frame(tls)
                    require(remote[0] == '127.0.0.1' and names == original['tls_names'],
                            'DoT source or TLS name differs')
                    answers, authority, options = record_sections(query)
                    upstream_header = list(struct.unpack_from('!5H', query, 2))
                    require(upstream_header[0] == 0x0100 and upstream_header[1:] == [1, 0, 0, 1]
                            and query[12:12 + len(question)] == question and not answers and not authority
                            and len(options) == 1 and options[0].owner == '' and options[0].kind == 41
                            and options[0].data == ecs_option(network, prefix, 0),
                            'cold upstream ECS or question differs')
                    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, spec['ttl'], 4)
                    answer += ipaddress.ip_address(spec['scoped_answer']).packed
                    write_frame(tls, query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 1)
                                + question + answer + opt(ecs_option(network, prefix, scope)))
                    replies = []
                    for i, address in enumerate(spec['client_addresses']):
                        if i:
                            client.send(requests[i])
                        value = packet(requests[i].hex(), client.recv(4096).hex(),
                                       dict(spec, client_address=address, answer=spec['scoped_answer']),
                                       spec['first_id'] + i, 32, 32, scope)
                        require(value == dict(original['clients'][i], source=32),
                                'client reply differs from the original outside ECS source')
                        replies.append(value)
                    ready, _, _ = select.select([tls, listener], [], [], spec['observation_ms'] / 1000)
                    require(listener not in ready and tls.pending() == 0, 'unexpected warm DoT work')
                    if tls in ready:
                        require(tls.recv(1) == b'', 'extra query on the original DoT stream')
                        quiet(listener, spec['observation_ms'] / 1000)
            pid = processes[0].pid
            binary = hashlib.sha256(Path(f'/proc/{pid}/exe').read_bytes()).hexdigest()
    return dict(process=pid, daemon_sha256=binary, clients=replies, tls_names=names,
                peer_requests=[1, 0], upstream_source=prefix, upstream_address=str(network),
                upstream_opt_flags=options[0].ttl, upstream_udp_payload=options[0].dns_class)


def verify_pair(report, reference, *, require_current=True):
    commit = report['source_commit']
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(report['runtime_source'], ROOT, commit, require_current=require_current)
    require(report['case'] == reference['case'] and report['input_sha256'] == reference['input_sha256'],
            'original and Rust inputs differ')
    runs = report['runs']
    require(len(runs) == 2 and all(type(run['process']) is int and run['process'] > 0 for run in runs)
            and runs[0]['process'] != runs[1]['process'], 'independent Rust daemon runs required')
    results = [{k: v for k, v in run.items() if k != 'process'} for run in runs]
    require(results[0] == results[1] and len(bytes.fromhex(runs[0]['daemon_sha256'])) == 32,
            'Rust executable or outcomes differ across trials')
    original = reference['observation']
    require(all(runs[0][key] == original[key] for key in
                ('tls_names', 'peer_requests', 'upstream_source', 'upstream_address', 'upstream_udp_payload'))
            and runs[0]['upstream_opt_flags'] == 0x8000 and original['upstream_opt_flags'] == 0
            and runs[0]['clients'] == [dict(row, source=32) for row in original['clients']],
            'DoT ECS behavior differs outside the measured cold ECS and upstream DO differences')


if __name__ == '__main__':
    require_isolated_namespace()
    inputs = ROOT / 'evidence/s05/resolver-ecs-capped-dot-inputs.json'
    fixture = Path(sys.argv[2])
    reference = json.loads(fixture.read_bytes())
    require(hashlib.sha256(inputs.read_bytes()).hexdigest() == reference['input_sha256'],
            'original fixture input differs')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runtime = capture_runtime_source(ROOT, commit)
    spec = json.loads(inputs.read_bytes())
    runs = [replay(spec, reference['observation']) for _ in range(2)]
    report = dict(case=spec['case'], source_commit=commit, runtime_source=runtime,
                  input_sha256=reference['input_sha256'],
                  reference_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(), runs=runs)
    verify_pair(report, reference)
    print(json.dumps(report, indent=2))
