"""Paired daemon replay of signed Q040 lifetimes in a loopback-only namespace."""

import argparse
from contextlib import contextmanager
from dataclasses import replace
import gzip
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.name
import dns.rrset
from dns.rdatatype import DNSKEY, DS

from capture_denial_corpus import exchange, records
from compare_policy_lists import require
from denial_corpus_cases import ROOT, cases, sha
from denial_corpus_fixture import Fixture, generate, projection
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, target
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from validation_lifetime_cases import AFTER, APEX, BEFORE, CUT, FAMILY, question, schedule, sources


def signed_fixture(kind):
    if kind in ('NSEC', 'NSEC3'):
        suffix = 'complete' if kind == 'NSEC' else 'valid-shape'
        case, = [c for c, _ in cases() if c['case_suffix'] == suffix]
        return generate(case, 'base'), {}
    now = int(time.time())
    zones = [dns.name.from_text(name) for name in ('.', 'example.', APEX, CUT)]
    keys = {zone: Ed25519PrivateKey.generate() for zone in zones}
    sets = {z: dns.rrset.from_rdata(z, 60, dns.dnssec.make_dnskey(k.public_key(), 'ED25519'))
            for z, k in keys.items()}
    checks = []

    def sign(signer, data, window='valid'):
        start, end = {'valid': (-60, 3600), 'expired': (-7200, -3600), 'future': (3600, 7200)}[window]
        sig = dns.dnssec.sign(data, keys[signer], signer, sets[signer][0],
                               inception=now + start, expiration=now + end)
        proof = dns.rrset.from_rdata(data.name, 60, sig)
        # Verify the signature independently inside its window and at the test clock.
        dns.dnssec.validate(data, proof, sets, now=now + start + 30)
        try:
            dns.dnssec.validate(data, proof, sets, now=now)
        except dns.dnssec.ValidationFailure:
            require(window != 'valid', 'current signature failed')
        else:
            require(window == 'valid', 'out-of-window signature accepted')
        checks.append(dict(owner=str(data.name), signer=str(signer), kind=dns.rdatatype.to_text(data.rdtype),
                           verdict=window, signature_sha256=sha(sig.to_digestable()),
                           inception=sig.inception, expiration=sig.expiration))
        return [data, proof]

    chain = {(z, DNSKEY): sign(z, sets[z]) for z in zones}
    for child in zones[1:]:
        data = dns.rrset.from_rdata(child, 60, dns.dnssec.make_ds(child, sets[child][0], 'SHA256'))
        chain[child, DS] = sign(child.parent(), data)
    cut = zones[-1]
    windows = {w: sign(cut.parent(), chain[cut, DS][0], w) for w in ('expired', 'future')}
    return Fixture(sets[dns.name.root][0].key, chain, [], [], now, checks, None), windows


@contextmanager
def daemon(binary, peer, fixture, capacity):
    route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(fixture.anchor))
    config = dict(views=[dict(clients='127.0.0.1/32', default=route)],
                  limits=dict(entries=1, validation_reuse_entries=capacity, validation_reuse_bytes=65536))
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / 'resolver.json'
        path.write_text(json.dumps(config))
        cmd = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--resolver-config', path, '--resource-report']
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proc:
            try:
                for prefix in (b'admin listening on ', b'DNS listening on 127.0.0.1:'):
                    require(select.select([proc.stdout], [], [], 5)[0], 'daemon readiness timed out')
                    line = proc.stdout.readline()
                    require(line.startswith(prefix), 'daemon readiness differs')
                with channel() as client:
                    client.connect(('127.0.0.1', int(line.rsplit(b':', 1)[1])))
                    yield client, proc
            finally:
                proc.terminate()
                try:
                    proc.communicate(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        require(proc.returncode == 0, 'daemon shutdown failed')


def await_signal_handlers(proc):
    """Listener readiness can precede SIGUSR1/SIGTERM handler installation."""
    deadline = time.monotonic() + 3
    required = (1 << (signal.SIGUSR1 - 1)) | (1 << (signal.SIGTERM - 1))
    while True:
        require(proc.poll() is None, 'daemon exited before resource signal readiness')
        try:
            status = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
        except FileNotFoundError:
            raise ValueError('daemon disappeared before resource signal readiness') from None
        caught = int(next(line.split()[1] for line in status if line.startswith('SigCgt:')), 16)
        if caught & required == required:
            return
        require(time.monotonic() < deadline, 'resource signal handlers were not installed')
        time.sleep(.005)


BASELINE_SCHEMA = 3
CURRENT_SCHEMA = 7


def decode_snapshot(raw, schema):
    """Bind the native sample to the requested producer, including archived schema 4."""
    require(type(schema) is int and schema in (BASELINE_SCHEMA, 4, 6, CURRENT_SCHEMA),
            'unknown resource schema')
    lines = [line for line in raw.decode().splitlines() if line.startswith('native_resource_budget ')]
    require(len(lines) == 1, 'missing or repeated native resource sample')
    items = lines[0].split()[1:]
    fields = dict(item.split('=', 1) for item in items)
    require(len(fields) == len(items), 'duplicate native resource field')
    require(fields.get('version') == str(schema) and fields.get('quiescent') == 'true',
            'resource snapshot unavailable or schema differs')
    keys = ('cache_entry_limit', 'cache_entries', 'cache_reserved_bytes',
            'validation_reuse_entries', 'validation_reuse_reserved_bytes',
            'failure_entries', 'validation_reuse_entry_limit', 'validation_reuse_byte_limit')
    if schema == CURRENT_SCHEMA:
        keys += ('failure_byte_limit', 'failure_reserved_bytes', 'failure_fifo_evictions')
    require(all(key in fields for key in keys), 'resource snapshot fields missing')
    values = {key: int(fields[key]) for key in keys}
    require(all(value >= 0 for value in values.values()), 'negative resource ownership')
    if schema == CURRENT_SCHEMA:
        failure_limit = int(fields.get('failure_byte_limit', '-1'))
        failure_charge = int(fields.get('failure_reserved_bytes', '-1'))
        failure_evictions = int(fields.get('failure_fifo_evictions', '-1'))
        require(failure_limit == min(int(fields.get('cache_byte_limit', '-1')), 1024 * 1024)
                and failure_charge == 0 and values['failure_entries'] == 0
                and int(fields.get('failure_expiry_records', '-1')) == 0
                and failure_evictions == 0,
                'native failure-cache accounting differs')
    return values


def snapshot(proc, schema=CURRENT_SCHEMA):
    """Request a complete measured sample only after both handlers are active."""
    await_signal_handlers(proc)
    proc.send_signal(signal.SIGUSR1)
    raw = b''
    while not (b'resource_unmeasured ' in raw and raw.endswith(b'\n')):
        require(select.select([proc.stderr], [], [], 3)[0] and len(raw) < 65536, 'incomplete report')
        packet = os.read(proc.stderr.fileno(), 8192)
        require(packet, 'missing resource report')
        raw += packet
    return decode_snapshot(raw, schema)


def supplied(fixture, windows, query, step):
    authority = query['kind'] == 'A'
    if authority:
        section = fixture.authority
    elif step in windows:
        section = windows[step]
    else:
        section = fixture.chain[dns.name.from_text(query['name']), dns.rdatatype.from_text(query['kind'])]
    copies = [rr.copy() for rr in section]
    if isinstance(step, tuple):
        for i, rr in enumerate(copies):
            rr.ttl = step[i % 2]
    return replace(fixture, answers=[] if authority else copies, authority=copies if authority else [])


def trial(binary, profile, fixture, windows, schema):
    results = []
    with channel('127.0.0.12') as peer, daemon(binary, peer, fixture, profile['capacity']) as (client, proc):
        require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong daemon')
        start = Path(f'/proc/{proc.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        initial = snapshot(proc, schema)
        for index, step in enumerate(profile['steps']):
            query = question(profile['kind'], step)
            selected = supplied(fixture, windows, query, step)
            case = dict(input_rcode='NXDOMAIN' if selected.authority else 'NOERROR', case_suffix='lifetime')
            result = exchange(client, peer, case, selected, str(index), query, 45000 + 10 * profile['index'] + index)
            results.append(result | dict(snapshot=snapshot(proc, schema), supplied=records(selected.answers or selected.authority)))
    return dict(process=sha(f'{proc.pid}:{start}'.encode()), exit_code=proc.returncode, initial=initial, replies=results)


def capture(args):
    require_isolated_namespace()
    builds = {'before': json.loads(BEFORE.read_bytes()), 'after': json.loads(AFTER.read_bytes())}
    binaries = {'before': args.before.resolve(), 'after': args.after.resolve()}
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    validate_runtime_source(builds['after']['runtime_source'], ROOT, builds['after']['source_commit'])
    require(same_runtime_source(ROOT, builds['after']['source_commit'], commit), 'runtime changed')
    inputs = sources()
    require(all(sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) == digest
                for p, digest in inputs.items()), 'uncommitted collector')
    hashes = {role: b['binary_sha256'] for role, b in builds.items()}
    require(all(sha(p.read_bytes()) == hashes[r] for r, p in binaries.items()), 'daemon changed')
    profiles = list(schedule())
    rows = []
    for order, roles in [(profiles, ['before', 'after']), (profiles[::-1], ['after', 'before'])]:
        for profile in order:
            fixture, windows = signed_fixture(profile['kind'])
            runs = [dict(role=r, **trial(binaries[r], profile, fixture, windows,
                                         BASELINE_SCHEMA if r == 'before' else CURRENT_SCHEMA)) for r in roles]
            chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
                     for (name, kind), pair in fixture.chain.items()}
            rows.append(dict(profile=profile, generated=fixture.generated, anchor=sha(fixture.anchor),
                             signatures=fixture.signature_checks, chain=chain, authority=projection(fixture.authority),
                             runs=runs))
    require(inputs == sources() and all(sha(p.read_bytes()) == hashes[r] for r, p in binaries.items()),
            'capture inputs changed')
    record = dict(schema=1, family=FAMILY, source_commit=commit, sources=inputs, binaries=hashes,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__), rows=rows)
    with args.output.open('xb') as out:
        out.write(gzip.compress(json.dumps(record, separators=(',', ':'), sort_keys=True).encode(), mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('before', 'after', 'output'):
        parser.add_argument('--' + argument, required=True, type=Path)
    capture(parser.parse_args())
