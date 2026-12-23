"""Observe the native iterative cache and reject unsupported ECS routes."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile

import replay_daemon_dnssec as dnssec
import replay_iterative_unsolicited_ecs as iterative
import replay_s05_integrated as integrated
import replay_signed_routes as signed
from observe_s05_cache import POOL, PROBE, overlay, sha
from replay_resolver_service import require
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    'tools/reference/replay_iterative_cache_boundary.py',
    'tools/reference/replay_iterative_unsolicited_ecs.py',
    'tools/reference/replay_s05_integrated.py',
    'tools/reference/replay_signed_routes.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py',
    'evidence/s05/resolver-iterative-inputs.json',
    'evidence/s05/resolver-iterative-reference.json',
)
processes = []
active_suite = None


@contextlib.contextmanager
def tracked_daemon(peer, **options):
    with integrated.integrated_daemon(peer, **options) as pair:
        processes.append(dict(pid=integrated.process_ids[-1], suite=active_suite))
        yield pair


def admission(binary):
    address, provider = b'127.0.0.12:8854', b'2.example'
    stamp = b'\x01' + bytes(8) + bytes([len(address)]) + address + b'\x20' + bytes(range(32))
    stamp += bytes([len(provider)]) + provider
    stamp = 'sdns://' + base64.urlsafe_b64encode(stamp).decode().rstrip('=')
    results = []
    with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.12', 8854))
        for mode in ('iterative', 'dnscrypt'):
            for validating in (False, True):
                for position in ('default', 'conditional', 'named'):
                    route = dict(mode=mode, validate=validating, ecs=True)
                    route.update(roots=['127.0.0.12']) if mode == 'iterative' else route.update(stamp=stamp)
                    fallback = dict(mode='udp', address='127.0.0.12:8854', validate=False)
                    view = dict(clients='0.0.0.0/0', default=route if position == 'default' else fallback)
                    if position == 'conditional':
                        view['rules'] = [dict(domains=['lab.example.com'], target=route)]
                    if position == 'named':
                        view['forwarders'] = [dict(name='blue', target=route)]
                    path = Path(folder) / 'resolver.json'
                    path.write_text(json.dumps(dict(views=[view])))
                    command = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen',
                               '127.0.0.1:0', '--resolver-config', str(path)]
                    result = subprocess.run(command, capture_output=True, timeout=5)
                    message = ('native ' + ('DNSCrypt' if mode == 'dnscrypt' else mode) +
                               ' ECS is not supported')
                    if mode == 'iterative' and position != 'default':
                        message = 'a conditional rule requires a forwarder'
                    require(result.returncode != 0 and message.encode() in result.stderr and
                            b'DNS listening' not in result.stdout,
                            f'unexpected {mode}/{validating}/{position} admission: {result.stderr!r}')
                    require(not select.select([peer], [], [], 0.02)[0],
                            'unsupported ECS route contacted its peer')
                    route['ecs'] = False
                    path.write_text(json.dumps(dict(views=[view])))
                    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as control:
                        try:
                            stdout, stderr = control.communicate(timeout=0.3)
                        except subprocess.TimeoutExpired:
                            control.terminate()
                            stdout, stderr = control.communicate(timeout=3)
                        if mode == 'iterative' and position != 'default':
                            require(control.returncode == 1 and message.encode() in stderr,
                                    'iterative forwarding shape control changed')
                            disabled = 'same-shape-rejection'
                        else:
                            require(control.returncode == 0 and b'DNS listening' in stdout,
                                    f'unscoped {mode}/{position} readiness control failed: {stderr!r}')
                            disabled = 'ready'
                    results.append(dict(mode=mode, validating=validating, position=position,
                                        exit_code=result.returncode, error=message,
                                        dns_ready=False, peer_queries=0, ecs_disabled=disabled))
    return results


def capture(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [row.split(':', 1)[0].strip() for row in
             Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'use a fresh loopback-only namespace')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dnssec.daemon = tracked_daemon
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), '--validation']
    output = io.StringIO()
    global active_suite
    with contextlib.redirect_stdout(output):
        active_suite = 'unsolicited'
        profiles, _ = iterative.compare()
        active_suite = 'signed'
        signed.compare_mode('iterative')
    observed = os.environ.get('TDNS_SYNTHETIC_CACHE_OBSERVATIONS')
    snapshots = ([json.loads(row) for row in Path(observed).read_text().splitlines()]
                 if observed and Path(observed).exists() else [])
    record = dict(schema=1, case='S05-ECS-001', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer),
                  admission_daemon_sha256=sha(args.admission_daemon),
                  admission_features=['dnscrypt', 'tdns-resolver/fixture-roots'],
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  processes=processes, profiles=profiles, results=output.getvalue().splitlines(),
                  snapshots=snapshots, admission=admission(args.admission_daemon))
    if args.observer_source:
        expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
        require((args.observer_source / POOL).read_bytes() == expected, 'iterative observer overlay differs')
        record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--admission-daemon', required=True, type=Path)
    parser.add_argument('--parent-netns', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--observer-source', type=Path)
    capture(parser.parse_args())
