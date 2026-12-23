"""Exercise private-source ECS over signed native resolver routes."""

import argparse
import contextlib
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

import replay_daemon_dnssec as dnssec
from observe_s05_cache import POOL, PROBE, overlay, sha
from policy_report_wire import record_sections, sections
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import channel, forwarding_zone, question, require
from compare_resolver_ecs_wire import ecs_option
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
RECIPES = (
    ('private-inferred', '10.23.0.31', '10.23.0.32', None),
    ('private-explicit', '127.0.0.31', '127.0.0.32', ('10.23.0.0', 24)),
    ('testnet-inferred', '192.0.2.31', '192.0.2.32', None),
    ('benchmark-inferred', '198.18.0.31', '198.19.0.32', None),
    ('ula-inferred', 'fd00:1234::31', 'fd00:1234::32', None),
    ('ula-explicit', '::1', '::1', ('fd00:1234::', 56)),
    ('public-v4-control', '127.0.0.31', '127.0.0.32', ('198.51.100.0', 24)),
    ('public-v6-control', '::1', '::1', ('2001:db8:1:100::', 64)),
)
ROUTES = ('udp-default', 'udp-conditional', 'dot-conditional', 'doh-conditional', 'dot-native', 'doh-native')
TCP_ROUTES = ('tcp-default', 'tcp-conditional', 'tcp-native')
ADDITIONAL_ROUTES = ('udp-native', 'dot-default', 'doh-default')
base_daemon = dnssec.daemon
active = {}
processes = []


def cases(coverage='standard'):
    routes = {'standard': ROUTES, 'tcp': TCP_ROUTES, 'additional': ADDITIONAL_ROUTES}
    require(coverage in routes, 'unknown private ECS coverage set')
    for route in routes[coverage]:
        for validating in (False, True):
            for recipe in RECIPES:
                # The pinned UDP signing peer accepts public IPv4 ECS. Its encrypted
                # counterpart also supports public IPv6. All private IPv6 cases run.
                if route.startswith(('udp-', 'tcp-')) and recipe[0] == 'public-v6-control':
                    continue
                yield route, validating, recipe


@contextlib.contextmanager
def dual_stack_daemon(peer, *, views, environment=None, zone=None, **limits):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        configuration = root / 'resolver.json'
        configuration.write_text(json.dumps(dict(views=views, limits=limits)))
        command = [sys.argv[1], '--admin-listen', '127.0.0.1:0', '--dns-listen', '[::]:0',
                   '--resolver-config', str(configuration)]
        if zone is not None:
            manifest = root / 'authority.json'
            manifest.write_text(json.dumps(dict(generation=1, zones=[zone])))
            command.extend(['--authority-config', str(manifest)])
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env=environment) as process:
            try:
                require(process.stdout.readline().startswith('admin listening on '), 'no admin readiness')
                line = process.stdout.readline().strip()
                require(line.startswith('DNS listening on [::]:'), 'no dual-stack DNS readiness')
                listener = ('127.0.0.1', int(line.rsplit(':', 1)[1]))
                with channel() as control:
                    control.connect(listener)
                    processes.append(process.pid)
                    yield control, listener
            finally:
                process.terminate()
                process.wait(timeout=4)
        require(process.returncode == 0, 'private ECS daemon shutdown failed')


@contextlib.contextmanager
def configured_daemon(peer, **options):
    views = copy.deepcopy(options['views'])
    for view in views:
        targets = [view['default']]
        targets.extend(rule['target'] for rule in view.get('rules', []))
        targets.extend(row['target'] for row in view.get('forwarders', []))
        for target in targets:
            if target.get('source') == '127.0.0.22':
                target['ecs'] = True
                if active['route'].startswith('tcp-'):
                    target.update(mode='tcp', address='127.0.0.12:8855')
        if active['route'].endswith('-default'):
            view['default'] = view.pop('rules')[0]['target']
        if active['route'] in ('tcp-native', 'udp-native'):
            target = view['rules'][0]['target']
            view['forwarders'] = [dict(name='blue', target=target)]
            view['rules'] = [dict(domains=['lab.example.com'], target=view['default'])]
            options['zone'] = forwarding_zone('lab.example.com')
    if views[0]['clients'] == '::/0':
        control = copy.deepcopy(views[0])
        control['clients'] = '127.0.0.0/8'
        views.append(control)
    options['views'] = views
    if views[0]['clients'] == '::/0':
        with dual_stack_daemon(peer, **options) as pair:
            yield pair
        return
    observed = []
    with base_daemon(peer, processes=observed, **options) as pair:
        processes.append(observed[0].pid)
        yield pair


def query(ident, explicit):
    body = ecs_option(ipaddress.ip_address(explicit[0]), explicit[1], 0) if explicit else b''
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0x8000, len(body)) + body
    return struct.pack('!6H', ident, 0x100, 1, 0, 0, 1) + question(dict(name='lab.example.com')) + opt


def reply(wire, ident, validating, explicit, public):
    require(wire[:2] == ident.to_bytes(2, 'big') and wire[3] & 15 == 0 and
            bool(wire[3] & 32) is validating, 'private ECS reply identity or validation differs')
    answers, _, _ = sections(wire)
    require([row[0] for row in answers] == [1, 46] and answers[0][2] == bytes([192, 0, 2, 1]),
            'private ECS signed answer differs')
    require(len(answers[1][2]) >= 18 and answers[1][2][:3] == bytes([0, 1, 15]),
            'private ECS signature algorithm or covered type differs')
    additional = [row for row in record_sections(wire)[2] if row.kind == 41]
    require(len(additional) == 1 and additional[0].ttl & 0x8000, 'private ECS response DO missing')
    actual = parse_ecs_option(additional[0].data)
    expected = None
    if explicit:
        expected = dict(family=1 if ipaddress.ip_address(explicit[0]).version == 4 else 2,
                        source=explicit[1], scope=(24 if ':' not in explicit[0] else 56) if public else 0,
                        address=explicit[0])
    require(actual == expected, 'private ECS client echo differs')
    return dict(address='192.0.2.1', signatures=[answers[1][2][2]], ad=validating, do=True, ecs=actual)


def capture(args):
    parent = os.environ.get('TDNS_PRIVATE_PARENT_NETNS')
    require(parent is not None and os.readlink('/proc/self/ns/net') != parent and
            [line.split(':', 1)[0].strip()
             for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'use a fresh isolated namespace for private ECS routes')
    for address in sorted({value for _, left, right, _ in RECIPES for value in (left, right)}):
        if address.startswith('127.') or address == '::1':
            continue
        bits = '128' if ':' in address else '32'
        subprocess.run(['ip', 'address', 'add', address + '/' + bits, 'dev', 'lo'] +
                       (['nodad'] if bits == '128' else []),
                       check=True, capture_output=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dnssec.daemon = configured_daemon
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), '--validation']
    results = []
    for route, validating, (recipe, left, right, explicit) in cases(args.coverage):
        active['route'] = route
        mode = 'tls' if route.startswith('dot') else 'https' if route.startswith('doh') else 'validation'
        ipv6 = ':' in left
        public = recipe.startswith('public-')
        relay = contextlib.nullcontext(None)
        if route.startswith('tcp-'):
            from s05_tcp_peer import signing_peer_relay
            relay = signing_peer_relay()
        with relay as relayed, dnssec.authority(mode, 'signed', validating,
                              native=route in ('dot-native', 'doh-native'),
                              clients='::/0' if ipv6 else '0.0.0.0/0') as (control, root, _peer):
            listener = ('::1', control.getpeername()[1]) if ipv6 else control.getpeername()
            replies = []
            cold = None
            for index, source in enumerate((left, right)):
                with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind((source, 0))
                    client.connect(listener)
                    client.settimeout(4)
                    ident = 32000 + index
                    client.send(query(ident, explicit))
                    wire = client.recv(4096)
                    try:
                        replies.append(reply(wire, ident, validating, explicit, public))
                    except ValueError as error:
                        raise ValueError(f'{route}/{validating}/{recipe}/{index}: '
                                         f'{error}, ID/flags={wire[:4].hex()}, '
                                         f'peer={dnssec.observations(root)}') from error
                trace = dnssec.observations(root)
                if index == 0:
                    require(all('ecs_request' in row or 'ecs' in row for row in trace),
                            'peer ECS observer missing')
                    disclosed = any(row.get('ecs_request') is not None or row.get('ecs') is True
                                    for row in trace)
                    require(len(trace) == (8 if validating else 1) and disclosed is public,
                            f'{route}/{validating}/{recipe}: private source or validation work differs {trace}')
                    cold = trace
                else:
                    require(trace == cold, 'private-source warm read repeated peer work')
            results.append(dict(route=route, validating=validating, recipe=recipe,
                                pid=processes[-1], replies=replies, cold_peer_queries=len(cold),
                                warm_peer_queries=0, peer_ecs=disclosed,
                                peer=[{key: value for key, value in row.items() if key != 'connection'}
                                      for row in cold]))
            if relayed is not None:
                require(relayed['queries'] == len(cold) and not relayed['errors'],
                        'TCP framing relay query count or source differs')
                results[-1]['tcp_relay'] = dict(relayed)
    record = dict(schema=1, case='S05-ECS-001', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  collector_sha256=sha(Path(__file__)), daemon_sha256=sha(args.daemon),
                  peer_sha256=sha(args.peer), results=results)
    record['coverage'] = args.coverage
    if args.coverage == 'tcp':
        record['tcp_peer_sha256'] = sha(ROOT / 'tools/reference/s05_tcp_peer.py')
    require(len(results) == len({row['pid'] for row in results}) == len(list(cases(args.coverage))),
            'private ECS route matrix process or case missing')
    observations = os.environ.get('TDNS_SYNTHETIC_CACHE_OBSERVATIONS')
    record['snapshots'] = ([json.loads(line) for line in Path(observations).read_text().splitlines()]
                           if observations and Path(observations).exists() else [])
    if args.observer_source:
        expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
        require((args.observer_source / POOL).read_bytes() == expected,
                'private ECS observation overlay differs')
        import hashlib
        record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--observer-source', type=Path)
    parser.add_argument('--coverage', choices=('standard', 'tcp', 'additional'), default='standard')
    capture(parser.parse_args())
