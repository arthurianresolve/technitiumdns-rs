"""Capture S05-FORWARD-003 upstream TCP FIN against pinned original and Rust daemons."""

import argparse
import json
import os
from pathlib import Path
import queue
import select
import signal
import socket
import subprocess
import tempfile
import threading
import time

import dns.message

from capture_doh_reuse import reference_files, sha
from compare_resolver_multi_target import expected_assemblies
from doh_fin_peer import peer
from replay_daemon_dnssec import certificates

ROOT = Path(__file__).resolve().parents[2]
MODES = ('original', 'rust-default', 'rust-reuse')
PROTOCOLS = ('TLSv1_2', 'TLSv1_3')


def forwarding():
    return dict(networkGroupMap={'127.0.0.1/32': 'one'},
                forwarders=[dict(name='peer', forwarderProtocol='Https', dnssecValidation=False,
                                 forwarderAddresses=['https://peer.lab.example.com:8854/dns-query (127.0.0.12:8854)'],
                                 connectionPool=dict(maxConnections=1, maxIdle=1, idleTimeoutMs=60000, maxAgeMs=120000))],
                groups=[dict(name='one', forwardings=[dict(domains=['*.fin.example'], forwarders=['peer'])])])


def reply_row(wire, request, phase):
    reply = dns.message.from_wire(wire)
    assert reply.id == request.id and reply.question == request.question
    return dict(phase=phase, id=reply.id, name=reply.question[0].name.to_text(), flags=reply.flags,
                rcode=reply.rcode(), answers=[str(value) for rrset in reply.answer for value in rrset],
                ttl=[rrset.ttl for rrset in reply.answer],
                answer_types=[rrset.rdtype for rrset in reply.answer],
                answer_owners=[rrset.name.to_text() for rrset in reply.answer],
                answer_classes=[rrset.rdclass for rrset in reply.answer],
                authority_count=len(reply.authority), additional_count=len(reply.additional),
                edns=reply.edns, edns_payload=reply.payload, edns_flags=reply.ednsflags,
                edns_options=[dict(code=int(option.otype), data=option.to_wire().hex()) for option in reply.options],
                ede=[dict(code=int(option.code), text=option.text) for option in reply.options if option.otype == 15])


def capture(args):
    namespace = os.readlink('/proc/self/ns/net')
    assert namespace != args.outer_namespace, 'capture requires a separate network namespace'
    record = dict(schema=1, case='S05-FORWARD-003', mode=args.mode, protocol=args.protocol,
                  namespace=namespace, outer_namespace=args.outer_namespace, queries=[],
                  incomplete_windows=[], quiet_ms=150, failure_expiry_wait_ms=10200)
    with tempfile.TemporaryDirectory(prefix='tdns-doh-fin-') as tmp:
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
                       '--forwarding-config', str(config), '--forwarding-ca', str(directory / 'ca.crt'),
                       '--resource-report', '--dns-request-timeout-ms', '3000']
            if args.mode == 'rust-reuse':
                command.append('--forwarder-doh-reuse')
        error_path = args.output.parent / (args.output.stem + '.stderr')
        with peer(directory, args.protocol) as upstream, error_path.open('w') as errors:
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
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.bind(('127.0.0.1', 0))
                        client.connect(('127.0.0.1', 53054))
                        client.settimeout(4)
                        started = time.monotonic()
                        def send(name):
                            request = dns.message.make_query(name, 'A', use_edns=True, payload=1232)
                            request.id = 8101 + len(record['queries'])
                            client.send(request.to_wire())
                            return request
                        def receive(request, phase, before):
                            row = reply_row(client.recv(4096), request, phase)
                            row['peer_delta'] = len(upstream.requests) - before
                            record['queries'].append(row)
                        request = send('prime.fin.example.')
                        upstream.receive('prime.fin.example.').answer()
                        receive(request, 'prime', 0)
                        before = len(upstream.requests)
                        fin_started = time.monotonic()
                        held = send('held.fin.example.')
                        pending = upstream.receive('held.fin.example.')
                        deadline = time.monotonic() + 5
                        while True:
                            pending.answer('192.0.2.46', complete=False)
                            ready, _, _ = select.select([client], [], [], .05)
                            assert not ready, 'client answered before HTTP END_STREAM or TCP FIN'
                            record['incomplete_windows'].append(dict(connection=pending.connection,
                                                                       stream=pending.stream, ping_ack=True,
                                                                       no_reply_ms=50, end_stream=False,
                                                                       answer='192.0.2.46'))
                            pending.fin()
                            while True:
                                assert time.monotonic() < deadline, 'FIN response/retry observation expired'
                                ready, _, _ = select.select([client], [], [], .01)
                                if ready:
                                    receive(held, 'fin', before)
                                    pending = None
                                    break
                                try:
                                    pending = upstream.incoming.get_nowait()
                                except queue.Empty:
                                    continue
                                assert pending.query.question[0].name.to_text() == 'held.fin.example.'
                                assert len(record['incomplete_windows']) < 4, 'automatic replay exceeded fixture cap'
                                break
                            if pending is None:
                                break
                        fin_elapsed = time.monotonic() - fin_started
                        record['fin_failure_bound_ms'] = 2000
                        record['fin_result_before_deadline'] = fin_elapsed < 2
                        assert record['fin_result_before_deadline'], f'FIN result reached a request deadline: {fin_elapsed}'
                        upstream.quiet()
                        for phase, name, cold in [('recovery', 'recovery.fin.example.', True),
                                                  ('recovery-warm', 'recovery.fin.example.', False)]:
                            before = len(upstream.requests)
                            request = send(name)
                            if cold:
                                upstream.receive(name).answer()
                            receive(request, phase, before)
                            upstream.quiet()
                        time.sleep(10.2)
                        for phase, cold in [('failed-key-refetch', True), ('failed-key-warm', False)]:
                            before = len(upstream.requests)
                            request = send('held.fin.example.')
                            if cold:
                                upstream.receive('held.fin.example.').answer()
                            receive(request, phase, before)
                            upstream.quiet()
                        assert time.monotonic() - started < 20, 'schedule exceeded declared TTL bound'
                    record.update(peer_requests=list(upstream.requests), handshakes=list(upstream.handshakes),
                                  fin_commands=list(upstream.closes), data_witnesses=list(upstream.witnesses),
                                  tls_connections=upstream.accepted,
                                  live_tls_before_shutdown=len(upstream.active))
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
                        record['retained_entries'] = json.loads(lines.get(timeout=3))['retained_entries']
                    upstream.quiescent()
                    assert upstream.requests == record['peer_requests']
                    assert upstream.accepted == record['tls_connections']
                    record.update(live_tls_after_shutdown=len(upstream.active), peer_errors=list(upstream.errors))
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
        if args.mode != 'original':
            reports = [line for line in error_path.read_text().splitlines()
                       if line.startswith('forwarder_resource_budget version=3 ')]
            assert len(reports) == 1, 'missing or repeated final forwarder resource report'
            fields = dict(token.split('=', 1) for token in reports[0].split()[1:])
            record['shutdown_resources'] = {key: int(fields[key]) for key in
                                             ('active_in_use', 'queued_in_use', 'waiters_in_use',
                                              'single_flights', 'cache_entries', 'managed_connections_claimed')}
            assert fields['quiescent'] == 'true'
    args.output.write_text(json.dumps(record, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', required=True, type=Path)
    parser.add_argument('--runner', required=True, type=Path)
    parser.add_argument('--daemon', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', required=True, choices=MODES)
    parser.add_argument('--protocol', required=True, choices=PROTOCOLS)
    parser.add_argument('--outer-namespace', required=True)
    capture(parser.parse_args())


if __name__ == '__main__':
    main()
