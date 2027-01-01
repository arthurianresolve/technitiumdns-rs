"""Capture S05-FORWARD-003 on native HTTPS forwarding in fresh isolated servers.

The original host uses DnsServer.Forwarders without an application handler.
Rust selects the native resolver, with managed pooling or Hickory's own session.
The peer witnesses incomplete HTTP DATA before issuing a TCP-only FIN.
"""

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

from capture_doh_fin import reply_row
from capture_doh_reuse import reference_files, sha
from compare_resolver_multi_target import expected_assemblies
from doh_fin_peer import peer
from replay_daemon_dnssec import certificates

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT = 'https://peer.lab.example.com:8854/dns-query (127.0.0.12:8854)'
MODES = ('original', 'rust-managed', 'rust-hickory')


def native_config(managed):
    target = dict(mode='https', address='127.0.0.12:8854',
                  tls_name='peer.lab.example.com', source='127.0.0.1', validate=False)
    if managed:
        target['connection_pool'] = dict(maxConnections=1, maxIdle=1,
                                         idleTimeoutMs=60000, maxAgeMs=120000)
    return dict(views=[dict(clients='127.0.0.0/8', default=target)],
                limits=dict(workers=1, queue=0, waiters=4, entries=16,
                            failure_secs=1, client_ms=2000, worker_ms=3000))


def exercise(client, upstream, record):
    """Keep the incomplete result out of positive cache and observe recovery."""
    def send(name):
        request = dns.message.make_query(name, 'A', use_edns=True, payload=1232)
        request.id = 8201 + len(record['queries'])
        client.send(request.to_wire())
        return request

    def receive(request, phase, before):
        row = reply_row(client.recv(4096), request, phase)
        row['peer_delta'] = len(upstream.requests) - before
        record['queries'].append(row)

    prime = send('prime.fin.example.')
    upstream.receive('prime.fin.example.').answer()
    receive(prime, 'prime', 0)
    upstream.quiet()
    before = len(upstream.requests)
    started = time.monotonic()
    held = send('held.fin.example.')
    pending = upstream.receive('held.fin.example.')
    deadline = started + 2
    while True:
        pending.answer('192.0.2.46', complete=False)
        assert not select.select([client], [], [], .05)[0], 'reply before HTTP completion or FIN'
        record['incomplete_windows'].append(dict(connection=pending.connection,
                                                stream=pending.stream, ping_ack=True,
                                                no_reply_ms=50, end_stream=False,
                                                answer='192.0.2.46'))
        pending.fin()
        pending = None
        while pending is None and not select.select([client], [], [], .01)[0]:
            assert time.monotonic() < deadline, 'FIN result reached a caller deadline'
            try:
                pending = upstream.incoming.get_nowait()
            except queue.Empty:
                continue
            assert pending.query.question[0].name.to_text() == 'held.fin.example.'
            assert len(record['incomplete_windows']) < 4, 'automatic replay exceeded fixture cap'
        if pending is None:
            break
    receive(held, 'fin', before)
    record['fin_failure_bound_ms'] = 2000
    record['fin_result_before_deadline'] = time.monotonic() < deadline
    assert record['fin_result_before_deadline']
    upstream.quiet()

    for phase, name, cold in [
            ('failure-warm', 'held.fin.example.', False),
            ('recovery', 'recovery.fin.example.', True),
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


def capture(args):
    namespace = os.readlink('/proc/self/ns/net')
    assert namespace != args.outer_namespace, 'capture requires a separate network namespace'
    assert not args.output.exists(), 'capture refuses to replace an observation'
    record = dict(schema=1, case='S05-FORWARD-003/native-fin', mode=args.mode,
                  protocol=args.protocol, namespace=namespace, outer_namespace=args.outer_namespace,
                  queries=[], incomplete_windows=[], quiet_ms=150, failure_expiry_wait_ms=10200)
    with tempfile.TemporaryDirectory(prefix='tdns-native-fin-') as tmp:
        directory = Path(tmp)
        environment = certificates(directory)
        environment.update(NO_PROXY='*', no_proxy='*')
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', str(directory / 'cert.der'),
                        '-out', str(directory / 'leaf.pem')], check=True, stdout=subprocess.DEVNULL)
        config = directory / 'inputs.json'
        if args.mode == 'original':
            record['reference_files_sha256'] = reference_files(args.runner)
            config.write_text(json.dumps(dict(listener='127.0.0.1:53054', forwarder=ENDPOINT)))
            command = [str(args.reference_root / '.reference/dotnet/dotnet'), str(args.runner),
                       args.outer_namespace, str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                       str(ROOT / 'evidence/s04/core-wire-reference.json'), str(config),
                       expected_assemblies()['AdvancedForwardingApp'], tmp]
        else:
            config.write_text(json.dumps(native_config(args.mode == 'rust-managed')))
            command = [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen',
                       '127.0.0.1:53054', '--resolver-config', str(config), '--resource-report',
                       '--dns-request-timeout-ms', '3000']
        error_path = args.output.with_suffix('.stderr')
        # Native Hickory requests DNSSEC records even for this unsigned route.
        # Observe that flag on both implementations; do not normalize it away.
        with peer(directory, args.protocol, dnssec_ok=None) as upstream, error_path.open('w') as errors:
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
                        assert ready['route'] == 'native-https-forwarder' and ready['application_handler'] is False
                        record.update(assemblies=loaded, runtime=ready['runtime'], runner_sha256=sha(args.runner))
                    else:
                        while not lines.get(timeout=10).startswith('DNS listening on 127.0.0.1:53054'):
                            pass
                        record['daemon_sha256'] = sha(args.daemon)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.bind(('127.0.0.1', 0))
                        client.connect(('127.0.0.1', 53054))
                        client.settimeout(4)
                        exercise(client, upstream, record)
                    record.update(peer_requests=list(upstream.requests), handshakes=list(upstream.handshakes),
                                  fin_commands=list(upstream.closes), data_witnesses=list(upstream.witnesses),
                                  tls_connections=upstream.accepted, live_tls_before_shutdown=len(upstream.active))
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
                    assert upstream.requests == record['peer_requests'] and upstream.accepted == record['tls_connections']
                    record.update(live_tls_after_shutdown=len(upstream.active), peer_errors=list(upstream.errors))
                except Exception as error:
                    failure = dict(record, error_type=type(error).__name__, error=str(error),
                                   peer_requests=list(upstream.requests), peer_errors=list(upstream.errors),
                                   handshakes=list(upstream.handshakes))
                    args.output.with_suffix('.failure.json').write_text(json.dumps(failure, indent=2) + '\n')
                    raise
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
        if args.mode != 'original':
            prefix = 'native_resource_budget version=7 '
            reports = [line for line in error_path.read_text().splitlines() if line.startswith(prefix)]
            assert len(reports) == 1, 'missing or repeated final native resource report'
            fields = dict(token.split('=', 1) for token in reports[0].split()[1:])
            assert fields['quiescent'] == 'true'
            record['shutdown_resources'] = fields
    args.output.write_text(json.dumps(record, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', required=True, type=Path)
    parser.add_argument('--runner', required=True, type=Path)
    parser.add_argument('--daemon', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', required=True, choices=MODES)
    parser.add_argument('--protocol', required=True, choices=('TLSv1_2', 'TLSv1_3'))
    parser.add_argument('--outer-namespace', required=True)
    capture(parser.parse_args())


if __name__ == '__main__':
    main()
