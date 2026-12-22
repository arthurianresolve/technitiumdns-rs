"""Exercise the daemon against isolated authorities with independent signing keys."""
import contextlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from compare_resolver_clients import decode, same_record
from replay_resolver_service import (channel, daemon, fixture, forwarding_zone, hold, release, send,
                                     question, quiet, require, target)
from policy_report_wire import sections, report_text
from compare_resolver_signed_stale import signed_packet
from compare_resolver_signed_stale_expiry import validate_normalized as validate_signed_expiry


def wait_file(path, proc):
    end = time.monotonic() + 4
    while not path.exists():
        require(proc.poll() is None and time.monotonic() < end, f'peer did not produce {path.name}')
        time.sleep(0.005)


def certificates(root):
    import os
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    (root / 'ext').write_text('subjectAltName=DNS:peer.lab.example.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=Lab CA', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', 'ca.key', '-out', 'ca.crt')
    openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
            '-subj', '/CN=peer.lab.example.com', '-keyout', 'leaf.key', '-out', 'leaf.csr')
    openssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
            '-days', '1', '-extfile', 'ext', '-outform', 'DER', '-out', 'cert.der')
    openssl('pkcs8', '-topk8', '-nocrypt', '-in', 'leaf.key', '-outform', 'DER', '-out', 'key.der')
    return dict(os.environ, SSL_CERT_FILE=str(root / 'ca.crt'), SSL_CERT_DIR=str(root))


def check_conditional_fallback(client, peer):
    """Prove the competing UDP rule is live and reports its validation exception with DO clear."""
    name = 'outside.example.com'
    sent = send(client, name, 116)
    release(peer, hold(peer, name, dnssec_ok=True), '192.0.2.4', 60)
    reply = client.recv(4096)
    require(reply.startswith(struct.pack('!6H', 116, 0x8180, 1, 1, 0, 1) + question({'name': name})),
            'conditional fallback reply header or question changed')
    answers, _, options = sections(reply, answer_owner=name)
    require(answers == [(1, 60, bytes([192, 0, 2, 4]))]
            and options == [(41, 0, struct.pack('!3H', 15, 2, 33))]
            and sent[:2] == reply[:2], 'conditional fallback answer or EDE changed')


@contextlib.contextmanager
def authority(mode, scenario, validate, *, native=False, clients='127.0.0.1/32', **limits):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        encrypted = mode in ('tls', 'https')
        environment = certificates(root) if encrypted else None
        trace = root / 'trace'
        cmd = [sys.argv[2], sys.argv[3], '--daemon-peer', mode, scenario, folder]
        with trace.open('wb') as output, subprocess.Popen(cmd, stdout=output) as peer:
            try:
                wait_file(root / 'key', peer)
                key = (root / 'key').read_bytes()
                require(len(key) == 32, 'unexpected root key')
                route = dict(mode='udp', address='127.0.0.12:8854') if mode != 'iterative' else dict(
                    mode='iterative', roots=['127.0.0.12'])
                route.update(source='127.0.0.22', fixture_key=list(key), validate=validate)
                views = [dict(clients=clients, default=route)]
                zone = None
                with channel() as fallback:
                    if encrypted:
                        route.update(mode=mode, tls_name='peer.lab.example.com')
                    if mode != 'iterative':
                        # The pinned forwarder is a conditional zone inside a validating server.
                        views[0].update(default=dict(target(fallback), validate=True, fixture_key=list(key)),
                                        rules=[dict(domains=['lab.example.com'], target=route)])
                    if native:
                        require(encrypted, 'native matrix needs a TLS or HTTPS target')
                        zone = forwarding_zone('lab.example.com')
                        # An exact application match and the default both lead to
                        # the fallback observer. Neither can answer this fixture.
                        views[0].update(forwarders=[dict(name='blue', target=route)],
                                        rules=[dict(domains=['lab.example.com', 'outside.example.com'],
                                                    target=target(fallback))])
                    with daemon(None, views=views, environment=environment, zone=zone, **limits) as (client, _):
                        if native:
                            check_conditional_fallback(client, fallback)
                        yield client, root, peer
                        quiet(fallback)
                        require(peer.poll() is None, 'fixture authority failed')
            finally:
                peer.terminate()
                peer.wait(timeout=3)


def request(client, spec, offset, cd):
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, 0)
    header = struct.pack('!6H', spec['first_id'] + offset, 0x110 if cd else 0x100, 1, 0, 0, 1)
    query = question(spec)[:-4] + struct.pack('!HH', spec.get('record_type', 1), 1)
    wire = header + query + opt
    client.send(wire)
    return wire


def observations(root):
    return [json.loads(line) for line in (root / 'trace').read_bytes().splitlines()]


def matrix():
    issues = []
    modes = [('iterative', False), ('validation', False), ('tls', False), ('https', False),
             ('tls', True), ('https', True)]
    for mode, native in modes:
        try:
            compare_mode(mode, native)
        except (ValueError, OSError) as exc:
            issues.append((mode, native, str(exc)))
            print(mode, 'native', native, exc)
    require(not issues, str(issues))


def compare_mode(mode, native=False):
    spec, report = fixture('iterative' if mode == 'iterative' else 'validation')
    require([(r['scenario'], r['validation']) for r in report['trials']] ==
            [(r['scenario'], r['validation']) for r in spec['trials']], 'missing or reordered trial')
    for row in report['trials']:
        validate = row['validation']
        label = (mode, row['scenario'], validate)
        with authority(*label, native=native) as (client, root, _):
            for i in (0, 1, 2, 1):
                query = spec['queries'][i]
                sent = request(client, spec, i, query['cd'])
                reply = client.recv(4096)
                trace = observations(root)
                if i == 0:
                    cold = trace
                    require(cold and all(x['source'] == '127.0.0.22' and not x.get('ecs', False) for x in cold),
                            f'wrong peer source or ECS {cold}')
                    require(sum(x['type'] == 1 for x in cold) == 1, f'terminal retry {cold}')
                    insecure = row['scenario'] == 'insecure_delegation'
                    if mode == 'iterative':
                        attempts = (12 if insecure else 11) if validate else 4
                    else:
                        attempts = (9 if insecure else 8) if validate else 1
                    if insecure and validate:
                        # The current DS-signal reuse path avoids a redundant
                        # DNSKEY lookup for an authenticated insecure cut.
                        attempts -= 1
                    require(len(cold) == attempts, f'{label} peer count changed: {cold}')
                    if mode == 'iterative':
                        require({x['listener'] for x in cold} == {f'127.0.0.{n}:53' for n in range(12, 16)}
                                and all(not x['rd'] for x in cold), 'incomplete iterative delegation')
                    if mode in ('tls', 'https'):
                        transport = 'dot' if mode == 'tls' else 'doh2'
                        expected = ('peer.lab.example.com', None if mode == 'tls' else 'h2')
                        require(all(x['transport'] == transport and (x['sni'], x['alpn']) == expected
                                    and x['listener'] == '127.0.0.12:8854' and x['do'] is True
                                    and x['cd'] is validate
                                    for x in cold), f'encrypted flags or route differ {cold}')
                require(trace == cold, f'unexpected warm or CD traffic {trace}')
                exchange = dict(request=sent, response=reply, peer_queries=len(trace))
                actual = decode(exchange, query, i, spec, True)
                expected = dict(row['replies'][i])
                actual.pop('peer_queries')
                expected.pop('peer_queries')
                if (not validate and query.get('dnssec_ok', True)
                        and row['scenario'] != 'insecure_delegation'):
                    # Preserve the signature-complete answer obtained under
                    # upstream DO=1 for a client that requested DNSSEC data.
                    expected['answers'] = [*expected['answers'], 46]
                    expected['signatures'] = [{'type_covered': spec.get('record_type', 1),
                                               'algorithm': 15}]
                require(same_record(actual, expected), f'{label} got {actual}, expected {expected}')
            bare = struct.pack('!6H', 45001, 0x100, 1, 0, 0, 0) + question(spec)
            client.send(bare)
            plain = client.recv(4096)
            require(plain[:2] == bare[:2] and not sections(plain)[2] and not plain[3] & 32
                    and plain[3] & 15 == row['replies'][1]['rcode'] and observations(root) == cold,
                    f'wrong no-EDNS response {label}')
            print('Paired daemon', label, 'native', native, 'checked cold/warm/CD/checked, requests',
                  len(cold), 'original', len(row['peer']))


def signed_stale(name='signed-stale', expiry_control=True):
    import select

    spec, report = fixture(name)
    scenarios = [r['scenario'] for r in report['trials']]
    expiry_reference = None
    if expiry_control:
        expiry_spec, expiry_report = fixture('signed-stale-expiry')
        expected_expiry_spec = dict(spec, first_id=24000,
                                    wait_before_refresh_ms=10200, probe_after_ms=900,
                                    trials=[{'case': 'S05-STALE-002',
                                             'scenario': 'stale_signature_expiry',
                                             'validation': True, 'release': 'after_probe',
                                             'refresh': 'secure'}])
        require(expiry_spec == expected_expiry_spec and len(expiry_report['trials']) == 1,
                'signed expiry reference differs from daemon input')
        expiry_reference = expiry_report['trials'][0]
        validate_signed_expiry(expiry_reference, expiry_spec)
        require(len(expiry_report['expiry_margins_seconds']) == 2
                and all(type(margin) is int and margin >= 1
                        for margin in expiry_report['expiry_margins_seconds']),
                'signed expiry reference lacks the measured signature boundary')
        scenarios.append('stale_signature_expiry')
    for scenario in scenarios:
        expiry = scenario == 'stale_signature_expiry'
        reference = expiry_reference if expiry else next(r for r in report['trials'] if r['scenario'] == scenario)
        with authority('validation', scenario, True, stale_secs=spec['stale_window'],
                       stale_wait_ms=spec['refresh_wait_ms'],
                       failure_secs=1,
                       stale_retry_secs=spec['expiry_reset_ttl']) as (client, root, peer):
            signatures = {}
            for i, query in enumerate(spec['queries']):
                if i == 1:
                    time.sleep(10.2 if expiry else spec['prime_ttl'] + 0.1)
                sent = request(client, spec, i, query['cd'])
                if i == 1:
                    wait_file(root / 'refresh-held', peer)
                    if expiry:
                        require(not select.select([client], [], [], spec['refresh_wait_ms'] / 1000 + 0.1)[0],
                                'expired signature used while refresh was held')
                    if expiry or not reference['reply_before_release']:
                        (root / 'release-refresh').touch()
                wire = client.recv(4096)
                if i == 1 and not expiry and reference['reply_before_release']:
                    require(not (root / 'release-refresh').exists(), 'late release ordering')
                    (root / 'release-refresh').touch()
                    time.sleep(0.15)
                answers, _, extra = sections(wire)
                _, errors = report_text((), extra)
                ident, flags = struct.unpack_from('!HH', wire)
                trace = observations(root)
                row = dict(id=ident, phase=query['phase'], query_hex=sent.hex(), response_hex=wire.hex(),
                           rcode=flags & 15, ad=bool(flags & 32), cd=bool(flags & 16), ede=errors,
                           answers=[a[0] for a in answers], peer_queries=len(trace))
                print(scenario, query['phase'], row['answers'], row['ad'], errors, len(trace))
                actual, signature = signed_packet(row, query, i, spec)
                # On expiry, the candidate waits for the captured fresh
                # generation instead of serving the original's expired one.
                expected = dict(reference['replies'][2 if expiry and i == 1 else i])
                expected.update(id=spec['first_id'] + i, phase=query['phase'])
                generation = expected['signature']['generation']
                if generation not in signatures:
                    require(signature not in signatures.values(), 'replacement retained old signature')
                    signatures[generation] = signature
                require(signature == signatures[generation], 'signature changed without replacement')
                actual['signature']['generation'] = generation
                actual.pop('peer_queries')
                expected.pop('peer_queries')
                require(expected.pop('dnssec_ok', True) is True,
                        f'{scenario} frozen response lost DNSSEC OK')
                require(actual.pop('dnssec_ok') is True,
                        f'{scenario} {query["phase"]} lost the DNSSEC OK response flag')
                require(same_record(actual, expected), f'{scenario} actual {actual}, expected {expected}')
                if i == 2:
                    settled = trace
                if i == 3:
                    require(trace == settled, 'warm CD repeated validation')
            require(len(trace) == len(reference['peer']) + 1
                    and [r['leaf'] for r in trace if r.get('leaf')] == ['prime', 'refresh']
                    and sorted(r['type'] for r in trace[8:]) == sorted((spec.get('record_type', 1), 48)),
                    f'unexpected signed peer attempts {trace}')


def extended():
    spec, _ = fixture('validation')
    failures = []
    for case in ('mixed', 'mixed_bogus', 'nodata', 'bad_denial'):
        try:
            with authority('validation', case, True) as (client, root, _):
                wire = request(client, spec, 0, False)
                response = client.recv(4096)
                answers, auth, _ = sections(response)
                flags = struct.unpack_from('!H', response, 2)[0]
                print(case, hex(flags), [r[0] for r in answers], [r[0] for r in auth], len(observations(root)))
                require(wire[:2] == response[:2], 'wrong extended reply identifier')
                if case == 'mixed':
                    require(flags & 47 == 32 and [a[0] for a in answers] == [1, 46]
                            and answers[1][2][2] == 13, 'P-256 child did not authenticate')
                elif case == 'nodata':
                    require(flags & 15 == 0 and not answers and any(a[0] == 6 for a in auth), 'missing denial')
                else:
                    require(flags & 47 == 2 and not answers, 'invalid proof accepted')
        except (ValueError, OSError) as exc:
            failures.append((case, str(exc)))
    require(not failures, str(failures))


if __name__ == '__main__':
    failures = []
    for check in (matrix, signed_stale, lambda: signed_stale('signed-stale-retry', False),
                  lambda: signed_stale('signed-stale-aaaa', False), extended):
        try:
            check()
        except (ValueError, OSError) as exc:
            failures.append(exc)
            print(check.__name__, exc)
    if failures:
        raise failures[0]
