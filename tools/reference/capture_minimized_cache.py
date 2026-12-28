"""MI-022. Exercise adjacent names and types on one signed iterative cache."""

import argparse
from contextlib import ExitStack
import gzip
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec as dnssec
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, NS, NSEC, RRSIG, SOA

from capture_authority_handoff import encode, probe, request, running, send, zone
from capture_insecure_child import settled
from capture_iterative_recovery import answer
from capture_validation_lifetimes import await_signal_handlers
from compare_policy_lists import require
from independent_dnssec import LEAF, ZONES, verify
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, quiet
from verify_iterative_recovery import sha
from verify_minimized_cache import (ABSENT, CASE, CLIENTS, HOST, PRESENT, ROOT, SCHEDULE,
                                    original, validate)


def fixture(now):
    """Sign the pinned apex-to-z interval and an exact NODATA proof at its endpoint."""
    keys = {zone: Ed25519PrivateKey.generate() for zone in ZONES}
    public = {zone: dnssec.make_dnskey(key.public_key(), 'ED25519') for zone, key in keys.items()}

    def sign(rr, signer=LEAF):
        sig = dnssec.sign(rr, keys[signer], signer, public[signer], inception=now - 60, expiration=now + 3600)
        return rr, dns.rrset.from_rdata(rr.name, rr.ttl, sig)

    data = {(zone, DNSKEY): sign(dns.rrset.from_rdata(zone, 60, key), zone) for zone, key in public.items()}
    for parent, child in zip(ZONES, ZONES[1:]):
        ds = dnssec.make_ds(child, public[child], 'SHA256')
        data[child, DS] = sign(dns.rrset.from_rdata(child, 60, ds), parent)
        verify(data[child, DS], parent, data, now)
        require(dnssec.make_ds(child, data[child, DNSKEY][0][0], 'SHA256') in data[child, DS][0],
                'delegation and child DNSKEY differ')
    for zone in ZONES:
        verify(data[zone, DNSKEY], zone, data, now)
    for label, owner, kind, value in (
            ('soa', LEAF, SOA, HOST + ' hostmaster.lab.example.com. 1 60 60 600 60'),
            ('nx', LEAF, NSEC, PRESENT + ' NS SOA RRSIG NSEC DNSKEY'),
            ('nodata', PRESENT, NSEC, HOST + ' A RRSIG NSEC'),
            ('address', PRESENT, A, '192.0.2.77')):
        data[label] = sign(dns.rrset.from_text(owner, 60, 'IN', kind, value))
        verify(data[label], LEAF, data, now)
    return public[ZONES[0]].key, data


def respond(index, query, data):
    q, = query.question
    require(not (query.answer or query.authority or query.additional or query.options)
            and q.rdclass == 1 and not query.flags & (dns.flags.QR | dns.flags.RD | dns.flags.CD)
            and query.ednsflags == dns.flags.DO, 'unexpected iterative query')
    if index != 3 or q.rdtype == DNSKEY:
        result = answer(index, query, data, False)
        if index == 2 and q.rdtype == NS:
            # The usual ns.lab name would fall inside the signed absence interval.
            result.authority[:] = [dns.rrset.from_text(LEAF, 60, 'IN', 'NS', HOST)]
            result.additional[:] = [dns.rrset.from_text(HOST, 60, 'IN', 'A', '127.0.0.15')]
        return result
    result = dns.message.make_response(query)
    result.flags |= dns.flags.AA
    name = str(q.name)
    require(name in (ABSENT, PRESENT), 'unexpected terminal owner')
    if name == ABSENT:
        result.set_rcode(dns.rcode.NXDOMAIN)
        result.authority.extend(data['soa'] + data['nx'])
    elif q.rdtype == A:
        result.answer.extend(data['address'])
    else:
        result.authority.extend(data['soa'] + data['nodata'])
    return result


def proofs(section, data, now):
    """Authenticate each complete RRset and retain only synthetic values and signature hashes."""
    result = []
    for i in range(0, len(section), 2):
        rr, sig = section[i:i + 2]
        require(len(rr) == len(sig) == 1 and rr.rdclass == sig.rdclass == 1 and
                rr.name == sig.name and sig.rdtype == RRSIG and sig[0].type_covered == rr.rdtype and
                sig[0].algorithm == 15 and sig[0].signer == LEAF, 'incomplete signed RRset')
        verify((rr, sig), LEAF, data, now)
        result.append(dict(rr=[str(rr.name), int(rr.rdtype), rr[0].to_text()],
                           signature=sha(sig[0].to_wire())))
    return result


def exchange(client, msg, peers, data, now):
    send(client, msg)
    path = []
    while True:
        ready = select.select([client, *peers], [], [], 5)[0]
        require(ready and len(path) <= 16, 'missing or excessive iterative traffic')
        for sock in (sock for sock in ready if sock != client):
            wire, source = sock.recvfrom(65535)
            require(source[0] == '127.0.0.22', 'iterative source differs')
            upstream = dns.message.from_wire(wire)
            raw = respond(peers[sock], upstream, data).to_wire()
            sent = dns.message.from_wire(raw)
            require(upstream.is_response(sent) and len(raw) <= 1232, 'invalid iterative response')
            q, = upstream.question
            path.append([f'{sock.getsockname()[0]}:53', str(q.name), int(q.rdtype)])
            if peers[sock] == 3 and q.rdtype != DNSKEY:
                proofs(sent.answer + sent.authority, data, now)
            sock.sendto(raw, source)
        if client in ready:
            break
    response = dns.message.from_wire(client.recv(65535))
    require(msg.is_response(response) and response.question == msg.question and not response.options
            and not response.additional and response.edns == 0, 'client envelope differs')
    q, = response.question
    return dict(question=[response.id, client.getsockname()[0], str(q.name), int(q.rdtype), int(q.rdclass)],
                flags=int(response.flags), ednsflags=int(response.ednsflags), peer=path,
                answer=proofs(response.answer, data, now), authority=proofs(response.authority, data, now),
                ttl=[rr.ttl for rr in response.answer + response.authority])


def trial(binary, validating, schedule=SCHEDULE, *, environment=None):
    now = int(time.time())
    anchor, data = fixture(now)
    signed = {k: proofs(data[k], data, now)[0] for k in ('soa', 'nx', 'nodata', 'address')}
    with ExitStack() as stack:
        peers = {}
        for index in range(len(ZONES)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((f'127.0.0.{12 + index}', 53))
            peers[sock] = index
        route = dict(mode='iterative', roots=['127.0.0.12'], validate=validating,
                     fixture_key=list(anchor), source='127.0.0.22')
        local = encode(dict(generation=1, zones=[zone(1, 41, 'local.example.net.')]))
        daemon = stack.enter_context(running(binary, [dict(clients='127.0.0.0/8', default=route)],
                                    data=local, report=True, environment=environment))
        await_signal_handlers(daemon.process)
        clients = [stack.enter_context(channel(ip)) for ip in CLIENTS]
        for client in clients:
            client.connect(daemon.addr)
        replies = []
        for i, (name, kind) in enumerate(schedule):
            msg = request(name, 50000 + i, kind=kind, do=True)
            row = exchange(clients[i % 2], msg, peers, data, now)
            row['state'], _ = settled(daemon)
            row['local'] = probe(daemon, '127.0.0.1', 50500 + i, '192.0.2.41', name='www.local.example.net.')
            replies.append(row)
        stopped = daemon.stop()
        for sock in (*peers, *clients):
            quiet(sock)
        return dict(validation=validating, process=daemon.identity, anchor=sha(anchor),
                    fixture=signed, replies=replies, shutdown=stopped)


def capture(stock, output):
    require_isolated_namespace()
    build = audit(stock)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()

    def clean():
        require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all',
                                             '--', 'tools/reference'], cwd=ROOT),
                'commit capture tools before replay')
        return subprocess.check_output(['git', 'rev-parse', 'HEAD:tools/reference'], cwd=ROOT, text=True).strip()

    tools = clean()
    result = dict(schema=1, case=CASE, source_commit=commit, build=build, tools_tree=tools,
                  original_sha256=original(), parent=os.environ['TDNS_STALE_PARENT_NETNS'],
                  namespace=os.readlink('/proc/self/ns/net'),
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__),
                  trials=[trial(stock / 'tdnsd', mode) for mode in (False, True, True, False)])
    result['sources'] = sorted({path.relative_to(ROOT).as_posix() for module in list(sys.modules.values())
                                if getattr(module, '__file__', None) and
                                (path := Path(module.__file__).resolve()).is_relative_to(ROOT / 'tools/reference')})
    require(tools == clean() and audit(stock) == build, 'capture inputs changed')
    print(validate(result))
    with output.open('xb') as stream:
        stream.write(gzip.compress(encode(result), mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    capture(args.stock.resolve(), args.output.resolve())
