#!/usr/bin/env python3
"""Run the S03 release matrix in a fresh Linux network namespace."""

import argparse
import gzip
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from s03_daemon_loopback_policy import BINARY, ROOT, llvm_tools, run, sha

sys.path.insert(0, str(ROOT / 'tools/reference'))
from s03_stimuli import CASES, expected, inputs, question, MATRIX, MAP


def config(case, work):
    args = ['--admin-listen', '127.0.0.1:0']
    endpoint = '127.0.0.1:54053'
    flag = 'dns'
    if case.startswith('proxy'):
        flag = 'proxy-udp'
        args.extend(['--proxy-trust', '127.0.0.1'])
    if case in ('v6', 'mapped', 'link'):
        endpoint = '[::]:54053'
    if case in ('wild', 'trunc'):
        endpoint = '0.0.0.0:54053'
    if case.startswith(('dot-', 'doq-', 'doh2-')):
        flag = case.split('-')[0]
        args.extend(['--tls-cert', work / ('empty' if case == 'dot-empty' else 'cert'),
                     '--tls-key', work / 'key'])
    args.extend([f'--{flag}-listen', endpoint])
    if case.endswith('hybrid'):
        args.append('--tls-require-hybrid')
    if case.startswith('peer-'):
        args.extend(['--upstream-udp', {'peer-v6': '[::1]:54054', 'peer-mapped': '[::ffff:127.0.0.1]:54054',
                                       'peer-self': '192.0.2.1:54054'}.get(case, '127.0.0.1:54054')])
    if case.startswith('fwd-'):
        proto = case.split('-')[1]
        address = {'tls': '127.0.0.1:853', 'quic': '127.0.0.1:853',
                   'https': 'https://127.0.0.1/dns-query'}[proto]
        document = {'networkGroupMap': {'127.0.0.1/32': 'one'},
                    'forwarders': [{'name': 'peer', 'forwarderProtocol': proto.capitalize(),
                                    'forwarderAddresses': [address], 'dnssecValidation': False}],
                    'groups': [{'name': 'one', 'forwardings': [
                        {'domains': ['forward.example'], 'forwarders': ['peer']}]}]}
        (work / 'forward.json').write_text(json.dumps(document))
        args.extend(['--forwarding-config', work / 'forward.json', '--forwarding-ca',
                     work / ('empty' if case.endswith('empty') else 'cert')])
    if case.startswith(('native-', 'cut-', 'local-')):
        view = {'clients': '127.0.0.1/32', 'default': {'mode': 'udp',
                'address': '127.0.0.1:54054', 'validate': False}}
        if case.startswith('native-tls'):
            view['default'].update(mode='tls', tls_name='s03.invalid')
        (work / 'resolver.json').write_text(json.dumps({'views': [view]}))
        if case.startswith('native-'):
            (work / 'cache').mkdir(exist_ok=True)
            policy = {'clients': ['127.0.0.1/32'], 'cache_directory': str(work / 'cache'),
                      'advanced': {'groups': [{'name': 'empty'}]}}
            (work / 'policy.json').write_text(json.dumps(policy))
            args.extend(['--blocking-config', work / 'policy.json'])
        if case != 'native-off':
            args.extend(['--resolver-config', work / 'resolver.json'])
        authority = {'generation': 1, 'zones': [{'origin': 'lab.example.com.', 'serial': 1,
                     'primary': 'ns.lab.example.com.', 'records': [
                         {'name': 'child.lab.example.com.', 'type': 'NS',
                          'value': 'ns.child.lab.example.com.', 'ttl': 60},
                         {'name': 'www.lab.example.com.', 'type': 'A',
                          'value': '192.0.2.53', 'ttl': 60}]}]}
        (work / 'authority.json').write_text(json.dumps(authority))
        args.extend(['--authority-config', work / 'authority.json'])
    if case.startswith('out-'):
        args.extend(['--outbound-v6', '::1'] if case.endswith('6')
                    else ['--outbound-v4', '127.0.0.1'])
        if case == 'out-peer':
            args.extend(['--upstream-udp', '127.0.0.1:54054'])
    if case.endswith('-forward'):
        (work / 'empty.json').write_text('{"networkGroupMap":{},"forwarders":[],"groups":[]}')
        args.extend(['--forwarding-config', work / 'empty.json'])
        if case == 'stale-forward':
            args.extend(['--serve-stale-seconds', '10'])
    if case == 'stale-peer':
        args.extend(['--upstream-udp', '127.0.0.1:54054', '--serve-stale-seconds', '10'])
    return args


def exchange(case):
    if case.startswith(('fwd-', 'doq-')) or case in ('out-peer', 'stale-peer'):
        return 'ready'
    data = question(case)
    if case.startswith(('tcp-', 'dot-', 'doh2-')):
        with socket.create_connection(('127.0.0.1', 54053), timeout=3) as tcp:
            if case.startswith(('dot-', 'doh2-')):
                context = ssl.create_default_context(cafile='cert')
                context.maximum_version = ssl.TLSVersion.TLSv1_2
                if case != 'doh2-no-alpn':
                    context.set_alpn_protocols(['dot' if case.startswith('dot-') else 'h2'])
                try:
                    tcp = context.wrap_socket(tcp, server_hostname='s03.invalid')
                except ssl.SSLError as error:
                    if case == 'dot-hybrid' and error.reason == 'TLSV1_ALERT_PROTOCOL_VERSION':
                        return 'protocol version alert'
                    raise
                if case.startswith('doh2-'):
                    with tcp:
                        return tcp.selected_alpn_protocol() or 'no ALPN'
            with tcp:
                if case == 'tcp-eof':
                    tcp.shutdown(socket.SHUT_WR)
                else:
                    tcp.sendall(b'\x00\x0b' if case == 'tcp-length' else len(data).to_bytes(2, 'big') + data)
                    if case == 'tcp-ignore':
                        tcp.shutdown(socket.SHUT_WR)
                with tcp.makefile('rb') as reader:
                    prefix = reader.read(2)
                    if not prefix:
                        return 'closed'
                    reply = reader.read(int.from_bytes(prefix, 'big'))
                    if len(reply) != int.from_bytes(prefix, 'big'):
                        raise ValueError('incomplete frame')
                    return reply.hex()
    target = {'v6': '::1', 'link': 'fe80::53%lo'}.get(case, '127.0.0.1')
    with socket.socket(socket.AF_INET6 if ':' in target else socket.AF_INET, socket.SOCK_DGRAM) as client:
        if case.endswith('deny'):
            client.bind(('127.0.0.2', 0))
        client.settimeout(0.45)
        client.connect(socket.getaddrinfo(target, 54053, client.family, socket.SOCK_DGRAM,
                                          flags=socket.AI_NUMERICHOST)[0][4])
        client.send(data)
        try:
            return client.recv(4096).hex()
        except socket.timeout:
            return 'silent'


def answer(peer, case):
    peer.settimeout(4)
    request, client = peer.recvfrom(4096)
    if request[12:30].lower() != question(case)[12:] or not request[2] & 1:
        raise ValueError('wrong upstream question')
    count = 32 if case == 'peer-large' else 1
    records = b''.join(bytes.fromhex('c00c000100010000003c0004c00002') + bytes([53 + i])
                       for i in range(count))
    peer.sendto(request[:2] + bytes.fromhex('81800001') + count.to_bytes(2, 'big')
                + bytes(4) + request[12:30] + records, client)
    return 1


def capture(case, work, raw, binary):
    family = socket.AF_INET6 if case == 'peer-v6' else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as peer, ThreadPoolExecutor(1) as pool:
        host = {'peer-v6': '::1', 'peer-self': '192.0.2.1'}.get(case, '127.0.0.1')
        peer.bind((host, 54054))
        reply = pool.submit(answer, peer, case) if case.startswith('peer-') or case == 'native-a' else None
        process = subprocess.Popen([binary, *config(case, work)], cwd=work, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        try:
            result = None
            limit = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < limit:
                line = process.stdout.readline()
                if b' listening on ' in line and b'54053' in line:
                    result = exchange(case)
                    time.sleep(0.12)
                    break
                if not line:
                    break
            if result is not None:
                process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=6)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        count = reply.result() if reply else 0
        peer.setblocking(False)
        try:
            peer.recvfrom(65535)
        except BlockingIOError:
            pass
        else:
            raise ValueError(f'{case} unexpectedly sent an upstream request')
        return [process.returncode, result, stderr.decode().strip(), count]


def branches(raw, binary, llvm, sites):
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / 'one.profdata'
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        data = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                              *(ROOT / path for path in sorted({s['path'] for s in sites}))))['data'][0]
    by_name = {f['name']: f for f in data['functions']}
    counts = {}
    for i, site in enumerate(sites):
        for j, slot in enumerate(site['occurrences']):
            f = by_name[slot['compiled_occurrence']]
            b = f['branches'][slot['branch_index']]
            if (f['filenames'][b[6]] != str(ROOT / site['path']) or
                    b[:4] != [site['line'], site['column'], slot['end_line'], slot['end_column']]):
                raise ValueError('release slot changed')
            if b[4] or b[5] or f['count']:
                counts[f'{i}.{j}'] = [b[4], b[5], f['count']]
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=BINARY)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    base = json.loads(MAP.read_bytes())
    if (sha(binary) != base['binary_sha256']
            or run('git', 'rev-parse', 'HEAD:crates').strip() != base['crate_tree']):
        raise ValueError('daemon identity differs')
    llvm = llvm_tools()
    if args.replay:
        work = args.replay.resolve()
        record = json.loads((work / 'observations.json').read_bytes())
    else:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh unshare -Urn namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        run('ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
        run('ip', '-6', 'addr', 'add', 'fe80::53/64', 'dev', 'lo', 'nodad')
        work = Path(tempfile.mkdtemp(prefix='s03-matrix.', dir=ROOT / '.reference'))
        print(work, flush=True)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
            '-keyout', work / 'key', '-out', work / 'cert')
        (work / 'empty').write_text('')
        record = dict(inputs=inputs(ROOT), certificate_sha256=sha(work / 'cert'), trials=[{}, {}])
    os.chdir(work)
    if record['inputs'] != inputs(ROOT) or record['certificate_sha256'] != sha(work / 'cert'):
        raise ValueError('matrix inputs changed')
    for n, trial in enumerate(record['trials']):
        for case in CASES:
            archive = work / f'{case}-{n}.profraw.gz'
            with tempfile.TemporaryDirectory() as tmp:
                raw = Path(tmp) / 'daemon.profraw'
                if args.replay:
                    raw.write_bytes(gzip.decompress(archive.read_bytes()))
                    outcome = trial[case]['outcome']
                else:
                    outcome = capture(case, work, raw, binary)
                    archive.write_bytes(gzip.compress(raw.read_bytes(), compresslevel=1))
                if outcome != expected(case):
                    raise ValueError(f'{case}: unexpected application outcome {outcome}')
                row = dict(profile_sha256=sha(raw), outcome=outcome,
                           counts=branches(raw, binary, llvm, base['sites']))
                if args.replay and row != trial[case]:
                    raise ValueError(f'{case}: replay differs')
                trial[case] = row
                print(n, case, flush=True)
    if args.replay:
        if record != json.loads(MATRIX.read_text()):
            raise ValueError('matrix differs')
    else:
        (work / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    print(len(CASES) * 2, 'profiles')


if __name__ == '__main__':
    main()
