"""Capture MI-003 connection counts with the same controlled peer and traffic.

Run with the reference verification environment. Every capture is placed in
a fresh user/network namespace; the stock .NET assemblies remain hash-pinned.
Only normalized synthetic observations are candidates for publication.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import dns.flags
import dns.message
import dns.rcode

from compare_resolver_multi_target import expected_assemblies
from compare_doh_reuse import expected_reference_files
from doh_reuse_peer import peer
from replay_daemon_dnssec import certificates

ROOT = Path(__file__).resolve().parents[2]
MODES = ('original', 'rust-default', 'rust-reuse')
SCHEDULE = [(client, f'{label}.reuse.example.') for client, label in
            [('127.0.0.1', 'one-a'), ('127.0.0.1', 'one-b'),
             ('127.0.0.2', 'two-a'), ('127.0.0.2', 'two-b')]]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def reference_files(runner):
    expected = expected_reference_files()
    actual = {name: sha(runner.parent / f'{name}.dll') for name in expected}
    assert actual == expected, 'reference binary inputs differ from frozen manifests'
    return actual


def forwarding():
    return dict(networkGroupMap={'127.0.0.1/32': 'one', '127.0.0.2/32': 'two'},
                forwarders=[dict(name='peer', forwarderProtocol='Https', dnssecValidation=False,
                                 forwarderAddresses=['https://peer.lab.example.com:8854/dns-query (127.0.0.12:8854)'])],
                groups=[dict(name=name, forwardings=[dict(domains=['*.reuse.example'], forwarders=['peer'])])
                        for name in ('one', 'two')])


def capture(args):
    namespace = os.readlink('/proc/self/ns/net')
    assert namespace != args.outer_namespace, 'capture requires a separate network namespace'
    record = dict(schema=1, case='S05-FORWARD-003', mode=args.mode, namespace=namespace,
                  outer_namespace=args.outer_namespace, queries=[], quiet_ms=150)
    with tempfile.TemporaryDirectory(prefix='tdns-doh-reuse-') as tmp:
        directory = Path(tmp)
        environment = certificates(directory)
        environment.update(NO_PROXY='*', no_proxy='*')
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', str(directory / 'cert.der'),
                        '-out', str(directory / 'leaf.pem')], check=True, stdout=subprocess.DEVNULL)
        config = directory / 'forwarding.json'
        config.write_text(json.dumps(forwarding()))
        if args.mode == 'original':
            record['reference_files_sha256'] = reference_files(args.runner)
            inputs = directory / 'inputs.json'
            inputs.write_text(json.dumps(dict(listener='127.0.0.1:53054', route=forwarding())))
            command = [str(args.reference_root / '.reference/dotnet/dotnet'), str(args.runner),
                       args.outer_namespace, str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                       str(ROOT / 'evidence/s04/core-wire-reference.json'), str(inputs), '0',
                       expected_assemblies()['AdvancedForwardingApp'], tmp, '--forwarder-trial']
        else:
            command = [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:53054',
                       '--forwarding-config', str(config), '--forwarding-ca', str(directory / 'ca.crt')]
            if args.mode == 'rust-reuse':
                command.append('--forwarder-doh-reuse')
        with peer(directory) as upstream, (args.output.parent / (args.output.stem + '.stderr')).open('w') as errors:
            with subprocess.Popen(command, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=errors, text=True) as process:
                lines = queue.Queue()
                def read_output():
                    for line in process.stdout:
                        lines.put(line.rstrip())
                reader = threading.Thread(target=read_output, daemon=True)
                reader.start()
                try:
                    record['process'] = process.pid
                    if args.mode == 'original':
                        ready = json.loads(lines.get(timeout=10))
                        loaded = {item['identity'].split(', ', 1)[0]: item['sha256'] for item in ready['assemblies']}
                        assert loaded == expected_assemblies() and ready['runtime'] == '10.0.16'
                        assert ready['process'] == process.pid and ready['listener'] == '127.0.0.1:53054'
                        record.update(assemblies=loaded, runtime=ready['runtime'], runner_sha256=sha(args.runner))
                    else:
                        while not lines.get(timeout=10).startswith('DNS listening on 127.0.0.1:53054'):
                            pass
                        record['daemon_sha256'] = sha(args.daemon)
                    started = time.monotonic()
                    for phase in ('cold', 'warm'):
                        for source, name in SCHEDULE:
                            assert time.monotonic() - started < 5, 'query schedule exceeded TTL allowance'
                            identifier = 8001 + len(record['queries'])
                            request = dns.message.make_query(name, 'A', use_edns=True, payload=1232)
                            request.id = identifier
                            before = len(upstream.requests)
                            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                                client.settimeout(3)
                                client.bind((source, 0))
                                client.connect(('127.0.0.1', 53054))
                                client.send(request.to_wire())
                                wire = client.recv(4096)
                            reply = dns.message.from_wire(wire)
                            assert reply.id == identifier and reply.question == request.question
                            answers = [str(value) for rrset in reply.answer for value in rrset]
                            record['queries'].append(dict(phase=phase, source=source, name=name, id=reply.id,
                                                          flags=reply.flags, rcode=reply.rcode(), answers=answers,
                                                          ttl=[rrset.ttl for rrset in reply.answer],
                                                          answer_types=[rrset.rdtype for rrset in reply.answer],
                                                          answer_owners=[rrset.name.to_text() for rrset in reply.answer],
                                                          answer_classes=[rrset.rdclass for rrset in reply.answer],
                                                          authority_count=len(reply.authority),
                                                          additional_count=len(reply.additional), edns=reply.edns,
                                                          edns_payload=reply.payload, edns_flags=reply.ednsflags,
                                                          edns_options=[dict(code=int(option.otype), data=option.to_wire().hex())
                                                                        for option in reply.options],
                                                          ede=[dict(code=int(option.code), text=option.text)
                                                               for option in reply.options if option.otype == 15],
                                                          peer_delta=len(upstream.requests) - before))
                    assert time.monotonic() - started < 5, 'query schedule exceeded TTL allowance'
                    time.sleep(.15)
                    record['peer_requests'] = list(upstream.requests)
                    record['tls_connections'] = upstream.connections
                    record['live_tls_before_shutdown'] = len(upstream.active)
                    if args.mode == 'original':
                        process.stdin.write('\n')
                        process.stdin.flush()
                    else:
                        process.send_signal(signal.SIGTERM)
                    assert process.wait(timeout=10) == 0
                    reader.join(timeout=3)
                    assert not reader.is_alive()
                    if args.mode == 'original':
                        assert reference_files(args.runner) == record['reference_files_sha256']
                    upstream.quiescent()
                    assert upstream.connections == record['tls_connections']
                    assert upstream.requests == record['peer_requests']
                    record['handshakes'] = list(upstream.handshakes)
                    record['live_tls_after_shutdown'] = len(upstream.active)
                    record['peer_errors'] = list(upstream.errors)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
    args.output.write_text(json.dumps(record, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', required=True, type=Path)
    parser.add_argument('--runner', required=True, type=Path)
    parser.add_argument('--daemon', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', choices=MODES)
    parser.add_argument('--outer-namespace')
    args = parser.parse_args()
    if args.mode:
        assert args.outer_namespace is not None
        capture(args)
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        outer = os.readlink('/proc/self/ns/net')
        for repeat in range(1, 3):
            for mode in MODES:
                output = args.output / f'{mode}-{repeat}.json'
                command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                           'ip link set lo up; exec "$@"', 'doh-reuse', sys.executable, '-B', str(Path(__file__).resolve()),
                           '--reference-root', str(args.reference_root.resolve()), '--runner', str(args.runner.resolve()),
                           '--daemon', str(args.daemon.resolve()), '--output', str(output.resolve()),
                           '--mode', mode, '--outer-namespace', outer]
                with (args.output / f'{mode}-{repeat}.log').open('w') as log:
                    subprocess.run(command, cwd=ROOT, stdout=log, stderr=log, check=True, timeout=40)
                result = json.loads(output.read_text())
                print(mode, repeat, 'TLS', result['tls_connections'], 'POSTs', len(result['peer_requests']), flush=True)


if __name__ == '__main__':
    main()
