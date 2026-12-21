"""Measure algorithm-19 KSK rollover through an authenticated parent over native DoT."""
import base64
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import ssl
import struct
import subprocess
import tempfile
import time

from check_bind_ipv6_forwarding import CLIENT_ECS, HOST, HYBRID, SOURCE, service, tls_control
from check_bind_parent_ds import ROOT, sha256, wait_port
from check_mtl_dot import PARENTS, PEER, RESOLVER, authority_question, check_root_ds, configure, ds_fields, prepare_tls
from check_mtl_forks import ABSENT, FIXTURE, LEAF, ZONE, exchange, wire_name
from check_mtl_rollover import key_id, keys_from_zone, signature_observations, zone_signatures
from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option
from compare_resolver_validation import same_record
from mtl_dot_parent_change import (
    COLD, SECOND, capture_schedule, replace_zonefile, resolver_service, short_ttl, verify_schedule,
)
from policy_report_wire import record_sections
from replay_native_ecs_private import parse_ecs_option
from replay_native_stale_referral import require_isolated_namespace

FIXTURES = ROOT / 'evidence/s05/fixtures/q044-mtl-ksk'
CHILD = (FIXTURE, *(FIXTURES / f'{p}.zone' for p in ('overlap', 'retired-only', 'replacement')))
PARENT = (PARENTS / 'example.zone', FIXTURES / 'both-ds.zone', FIXTURES / 'new-ds.zone')
# Parent and child serials are also the one-based indices of the zone files.
PHASES = (('initial', 1, 1), ('prepublish', 1, 2), ('both-ds', 2, 2),
          ('cutover', 3, 2), ('retired-signature', 3, 3), ('replacement', 3, 4))
OLD, NEW, ZSK = 27243, 11117, 46194
TTL = 2


def fixture_digests():
    return {str(p.relative_to(ROOT)): sha256(p) for p in (*PARENT, *CHILD, PARENTS / 'root.zone')}


def direct(context, name, kind):
    wire = authority_question(context, name, kind, 0x5600 + kind, dnssec=kind == 48)
    flags, = struct.unpack_from('!H', wire, 2)
    require(flags & 0x860f == 0x8400, 'authority control missing complete NOERROR answer')
    answers = record_sections(wire)[0]
    records = [r for r in answers if r.kind == kind and r.owner + '.' == name and r.dns_class == 1]
    require(records and all(r.ttl == TTL for r in records), 'authority RRset or TTL differs')
    if kind == 6:
        soa, = records
        return struct.unpack_from('!I', soa.data, len(soa.data) - 20)[0]
    if kind == 43:
        return sorted(rr.data.hex() for rr in records)
    return dict(keys=sorted(key_id(r.data) for r in records), sigs=signature_observations(wire, answers))


def publish(root, authority, context, previous, parent, child):
    changed = False
    for target, sources, old, new in [('parent.zone', PARENT, previous[0], parent),
                                       ('mtl.zone', CHILD, previous[1], child)]:
        if old != new:
            replace_zonefile(root / target, short_ttl(sources[new - 1].read_text(), TTL))
            changed = True
    if changed:
        authority.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(authority.poll() is None, 'authority exited during reload')
        if (direct(context, 'example.', 6), direct(context, ZONE, 6)) == (parent, child):
            return dict(parent=parent, child=child, ds=direct(context, ZONE, 43), **direct(context, ZONE, 48))
        time.sleep(0.05)
    raise TimeoutError('authority did not publish the requested serials')


def client_reads(endpoint, family):
    addr = ipaddress.ip_address(CLIENT_ECS[family][0])
    rows = []
    for name, kind in [(LEAF, 1), (ZONE, 48), (ABSENT, 1)]:
        wire, row = exchange(endpoint, name, 0x5700 + len(rows), kind=kind, options=ecs_option(addr, addr.max_prefixlen, 0))
        answers, auth, extra = record_sections(wire)
        edns, = [r for r in extra if r.kind == 41]
        rows.append(dict(row, ecs=parse_ecs_option(edns.data), keys=sorted(key_id(r.data) for r in answers if r.kind == 48),
                         sigs=signature_observations(wire, answers + auth)))
    return rows


def trial(nsd, daemon, family):
    require_isolated_namespace()
    subprocess.run(['ip', '-6', 'addr', 'add', SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True)
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        root = Path(folder)
        env = prepare_tls(root)
        configure(root, 'valid', False, parent_path=root / 'parent.zone')
        for filename, fixture in [('mtl.zone', CHILD[0]), ('parent.zone', PARENT[0])]:
            (root / filename).write_text(short_ttl(fixture.read_text(), TTL))
        path = root / 'resolver.json'
        config = json.loads(path.read_bytes())
        config['limits'] = dict(failure_secs=TTL, stale_secs=0, prefetch_trigger=0)
        path.write_text(json.dumps(config))
        context = ssl.create_default_context(cafile=root / 'ca.crt')
        context.set_alpn_protocols(['dot'])
        nsd_env = dict(env, OPENSSL_CONF=str(root / 'openssl.cnf'))
        authority = stack.enter_context(service([nsd, '-d', '-c', 'nsd.conf'], root, root / 'nsd.log', nsd_env))
        wait_port(PEER, authority)
        require(Path(f'/proc/{authority.pid}/exe').samefile(nsd), 'authority executable differs')
        tls = tls_control(root, 'tls', HYBRID)

        def start_resolver(manager, endpoint):
            proc = manager.enter_context(resolver_service(root, daemon, endpoint, env))
            wait_port(endpoint, proc)
            require(Path(f'/proc/{proc.pid}/exe').samefile(daemon), 'resolver executable differs')
            return proc

        persistent = start_resolver(stack, RESOLVER)
        second = stack.enter_context(ExitStack())
        restarted = start_resolver(second, COLD)
        pids = [authority.pid, persistent.pid, restarted.pid]
        phases = []
        previous = (1, 1)
        for label, parent, child in PHASES:
            published = publish(root, authority, context, previous, parent, child)
            if label == 'both-ds':
                second.close()
                restarted = start_resolver(second, COLD)
                pids.append(restarted.pid)
            if phases:
                time.sleep(TTL + 0.15)
            started = time.monotonic_ns()
            clients = [client_reads(endpoint, family) for endpoint in (RESOLVER, COLD)]
            require(all(p.poll() is None for p in (authority, persistent, restarted)), 'service exited during rollover')
            phases.append(dict(phase=label, authority=published, clients=clients, pids=[persistent.pid, restarted.pid],
                               start_ns=started, finish_ns=time.monotonic_ns()))
            previous = parent, child
        return dict(family=family, tls_control=tls, namespace=os.readlink('/proc/self/ns/net'),
                    outer=os.environ['TDNS_STALE_PARENT_NETNS'], pids=pids, phases=phases)


def expected_publication(parent, child):
    text = CHILD[child - 1].read_text()
    keys = keys_from_zone(text, ttl=60)
    ksk_tags = {1: [OLD], 2: [OLD, NEW], 3: [OLD, NEW], 4: [NEW]}[child]
    require(sorted([*ksk_tags, ZSK]) == [k[0] for k in keys], 'fixture child key membership differs')
    ds_tags = {1: [OLD], 2: [OLD, NEW], 3: [NEW]}[parent]
    digests = []
    for line in text.splitlines():
        f = line.partition(';')[0].split()
        if f[3:7] != ['DNSKEY', '257', '3', '19']:
            continue
        wire = struct.pack('!HBB', 257, 3, 19) + base64.b64decode(f[7], validate=True)
        tag, _ = key_id(wire)
        if tag in ds_tags:
            digests.append((struct.pack('!HBB', tag, 19, 2) + hashlib.sha256(wire_name(ZONE) + wire).digest()).hex())
    parent_ds = sorted((struct.pack('!HBB', int(tag), int(alg), int(kind)) + bytes.fromhex(digest)).hex()
                       for tag, alg, kind, digest in ds_fields(PARENT[parent - 1], ZONE))
    require(len(digests) == len(ds_tags) and sorted(digests) == parent_ds, 'parent DS differs from child keys')
    signatures = zone_signatures(text, ttl=60)
    signers = {1: [OLD], 2: [NEW, OLD], 3: [OLD], 4: [NEW]}[child]
    sigs = [signatures[ZONE, 48, tag, True] for tag in signers]
    return dict(parent=parent, child=child, keys=keys, ds=parent_ds, sigs=sigs), signatures


def check_client(rows, bogus, authority, signatures, ecs):
    for kind, row in zip(('leaf', 'keys', 'denial'), rows, strict=True):
        keys = authority['keys'] if kind == 'keys' and not bogus else []
        rcode = 2 if bogus else 3 if kind == 'denial' else 0
        require(type(row['rcode']) is int and row['rcode'] == rcode and row['ad'] is (not bogus) and row['aa'] is row['tc'] is False
                and row['keys'] == keys and row['ede'] == ([6] if bogus else [])
                and row['addresses'] == (['192.0.2.19'] if kind == 'leaf' and not bogus else [])
                and row['ecs'] == ecs, f'{kind}: incorrect client validation result')
        if bogus:
            expected, answers, auth = [], [], []
        elif kind == 'keys':
            expected = authority['sigs']
            answers, auth = sorted([48] * len(keys) + [46] * len(expected)), []
        elif kind == 'leaf':
            expected = [signatures[LEAF, 1, ZSK, True], signatures[ZONE, 2, ZSK, False]]
            answers, auth = [1, 46], [2, 46]
        else:
            expected = [signatures[ZONE, 47, ZSK, True], signatures[ZONE, 6, ZSK, False]]
            answers, auth = [], [6, 46, 46, 47]
        sigs = row['sigs']
        proofs = [[s['covered'], 'full' if s['full'] else 'condensed'] for s in sigs]
        require(proofs == row['proofs'] and row['repeated_ladder_bytes'] == 0
                and answers == row['answer_kinds'] and auth == row['authority_kinds']
                and 12 <= row['bytes'] <= 65535, f'{kind}: response sections differ')
        if kind == 'keys':
            # DNSKEY RRsets can return both signatures in either order.
            sigs = sorted(sigs, key=lambda s: s['tag'])
        require(same_record(sigs, expected), f'{kind}: returned signature differs from fixture')


def verify_trial(result):
    address = ipaddress.ip_address(CLIENT_ECS[result['family']][0])
    ecs = dict(family=1 if address.version == 4 else 2, source=address.max_prefixlen, scope=0, address=str(address))
    last_end = None
    for index, ((phase, parent, child), row) in enumerate(zip(PHASES, result['phases'], strict=True)):
        control, sigs = expected_publication(parent, child)
        actual = dict(row['authority'])
        actual['sigs'] = sorted(actual['sigs'], key=lambda sig: sig['tag'])
        require(row['phase'] == phase and same_record(actual, control), 'served parent DS, child keys or signature differs')
        require(row['pids'] == [result['pids'][1], result['pids'][2 if index < 2 else 3]]
                and len(row['clients']) == 2, 'overlap restart or client count differs')
        start, end = row['start_ns'], row['finish_ns']
        require(type(start) is int and type(end) is int and 0 < start < end
                and (last_end is None or start >= last_end + TTL * SECOND), 'previous cache lifetime still active')
        for client in row['clients']:
            check_client(client, phase == 'retired-signature', control, sigs, ecs)
        last_end = end


def verify(record, *, require_current=True):
    check_root_ds()
    verify_schedule(record, fixture_digests(), verify_trial, 4, require_current=require_current)


if __name__ == '__main__':
    capture_schedule(__file__, __doc__, fixture_digests(), trial, verify_trial, verify)
