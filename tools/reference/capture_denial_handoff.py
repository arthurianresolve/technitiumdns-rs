"""Capture the remaining Q040 questions against signed ordinary responses and live authority."""

import argparse
from dataclasses import replace
import gzip
import json
from pathlib import Path
import select
import socket
import struct
import time

import cryptography
import dns
import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from capture_authority_handoff import (
    LOCAL, encode, probe, read_exact, running, send, zone,
)
from capture_denial_corpus import query_for, records
from compare_policy_lists import require
from denial_corpus_cases import sha
from denial_corpus_fixture import projection
from denial_handoff_fixture import APEX, EXPIRES, generate, schedule
from handoff_cases import orders, provenance
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, quiet, target


class Peer:
    def __init__(self, sock, listener, case, fixture):
        self.socket, self.listener, self.case, self.fixture = sock, listener, case, fixture
        self.events = []
        self.held = None
        self.initial_ds_sent = False

    def respond(self, packet, source, *, ttl=None, stream=None):
        msg = dns.message.from_wire(packet)
        q, = msg.question
        require(source[0] == '127.0.0.22', 'wrong controlled upstream source')
        response = dns.message.make_response(msg, recursion_available=True)
        suffix = self.case['case_suffix']
        key = q.name, q.rdtype
        leaf = str(q.name).lower() == self.case['query']['qname'].lower() and (
            dns.rdatatype.to_text(q.rdtype) == self.case['query']['qtype'])
        if q.rdtype == dns.rdatatype.DS and leaf:
            leaf = not self.initial_ds_sent
            self.initial_ds_sent = True
        if key in self.fixture.chain and not leaf:
            response.answer.extend(self.fixture.chain[key])
        elif q.rdtype == dns.rdatatype.NS:
            response.set_rcode(dns.rcode.SERVFAIL)
        else:
            require(q.rdtype in (dns.rdatatype.A, dns.rdatatype.DS, dns.rdatatype.MX,
                                 dns.rdatatype.CNAME, dns.rdatatype.DNAME),
                    f'unexpected controlled question {q}')
            if q.rdtype in (dns.rdatatype.CNAME, dns.rdatatype.DNAME):
                response.answer.extend(rr for rr in self.fixture.answers
                                       if rr.name == q.name and (rr.rdtype == q.rdtype or
                                           rr.rdtype == dns.rdatatype.RRSIG and rr[0].type_covered == q.rdtype))
            else:
                response.answer.extend(rr for rr in self.fixture.answers
                                       if suffix != 'cname-terminal-negative' or str(q.name) == self.case['query']['qname'])
                response.authority.extend(self.fixture.authority)
                response.set_rcode(dns.rcode.from_text(self.case['input_rcode']))
            if ttl is not None:
                for section in (response.answer, response.authority):
                    for rrset in section:
                        rrset.ttl = ttl
            if suffix == 'client-metadata-and-diagnostic':
                response.use_edns(options=[dns.edns.EDEOption(15, 'peer-only diagnostic')])
                response.additional.append(dns.rrset.from_text('unrelated.example.', 60, 'IN', 'A', '192.0.2.240'))
            ecs = [option for option in msg.options if option.otype == dns.edns.ECS]
            if ecs:
                require(len(ecs) == 1, 'multiple ECS questions')
                value, = ecs
                response.use_edns(options=[dns.edns.ECSOption(value.address, value.srclen, value.srclen)])
        wire = response.to_wire(max_size=65535)
        if stream is None:
            require(len(wire) <= max(512, msg.payload), 'controlled UDP response exceeds query capacity')
            self.socket.sendto(wire, source)
        else:
            stream.sendall(struct.pack('!H', len(wire)) + wire)
        self.events.append(dict(name=str(q.name), kind=dns.rdatatype.to_text(q.rdtype), flags=int(msg.flags),
                                transport='udp' if stream is None else 'tcp',
                                ednsflags=int(msg.ednsflags), options=[[int(o.otype),o.to_wire().hex()] for o in msg.options],
                                rcode=dns.rcode.to_text(response.rcode()), query_sha256=sha(packet),
                                response_sha256=sha(wire), answer=records(response.answer),
                                authority=records(response.authority), wire_bytes=len(wire)))

    def hold(self):
        require(select.select([self.socket], [], [], 5)[0], 'no held peer query')
        self.held = self.socket.recvfrom(65535)
        self.held_at_ns = time.time_ns()
        msg = dns.message.from_wire(self.held[0])
        require(msg.question[0].rdtype == dns.rdatatype.A, 'held query is not the leaf')
        return msg

    def release(self):
        require(self.held is not None, 'no held query to release')
        self.respond(*self.held)
        self.held = None

    def drain(self, client, msg, phase, *, tcp=False):
        first = len(self.events)
        start = time.time_ns()
        while True:
            ready = select.select([client, self.socket, self.listener], [], [], 6)[0]
            require(ready and len(self.events) - first <= 64,
                    f'missing bounded denial response {phase}: {[(e["name"], e["kind"]) for e in self.events[first:]]}')
            if self.socket in ready:
                self.respond(*self.socket.recvfrom(65535))
            if self.listener in ready:
                stream, source = self.listener.accept()
                with stream:
                    stream.settimeout(5)
                    size, = struct.unpack('!H', read_exact(stream, 2))
                    self.respond(read_exact(stream, size), source, stream=stream)
            if client in ready:
                break
        if tcp:
            size, = struct.unpack('!H', read_exact(client, 2))
            wire = read_exact(client, size)
        else:
            wire = client.recv(65535)
        response = dns.message.from_wire(wire)
        require(response.id == msg.id and response.question == msg.question and
                str(response.question[0].name) == str(msg.question[0].name), 'client identity differs')
        return dict(phase=phase, id=msg.id, name=str(msg.question[0].name), flags=int(response.flags),
                    rcode=dns.rcode.to_text(response.rcode()), ednsflags=int(response.ednsflags),
                    query_flags=int(msg.flags), query_ednsflags=int(msg.ednsflags),
                    query_ecs=[dict(address=o.address, source=o.srclen, scope=o.scopelen)
                               for o in msg.options if o.otype == dns.edns.ECS],
                    reply_ecs=[dict(address=o.address, source=o.srclen, scope=o.scopelen)
                               for o in response.options if o.otype == dns.edns.ECS],
                    ede=[int(o.code) for o in response.options if o.otype == dns.edns.EDE],
                    options=[int(o.otype) for o in response.options],
                    answer=records(response.answer), authority=records(response.authority),
                    additional=records(response.additional), wire_bytes=len(wire), query_sha256=sha(msg.to_wire()),
                    response_sha256=sha(wire), start_ns=start, finish_ns=time.time_ns(),
                    peer=self.events[first:])

    def exchange(self, client, query, phase):
        send(client, query)
        return self.drain(client, query, phase)


def fixture_record(fixture):
    return dict(anchor_sha256=sha(fixture.anchor), generated=fixture.generated,
                signature_checks=fixture.signature_checks, answers=projection(fixture.answers),
                authority=projection(fixture.authority),
                chain={str(name) + '/' + dns.rdatatype.to_text(kind): records(value)
                       for (name, kind), value in fixture.chain.items()})


def question(case, ident, *, name=None, cd=False, do=True, ad=False, payload=1232, ecs=None):
    q = case['query']
    query = query_for(dict(name=name or q['qname'], kind=q['qtype'], cd=cd, do=do, ad=ad), ident)
    options = [] if ecs is None else [dns.edns.ECSOption(ecs, 32, 0)]
    query.use_edns(edns=0, ednsflags=dns.flags.DO if do else 0, payload=payload, options=options)
    return query


def trial(binary, case, ordinal, *, iterations=501):
    suffix = case['case_suffix']
    fixture = generate(case, iterations=iterations)
    evidence = fixture_record(fixture)
    limits = dict(workers=1, queue=0, waiters=2, entries=8, cache_bytes=32768,
                  client_ms=1200, worker_ms=5000, failure_secs=1)
    if suffix in ('entry-or-byte-or-zone-limit', 'partial-admission'):
        limits.update(entries=1, cache_bytes=1024)
    if suffix == 'eviction-and-expiry':
        limits['entries'] = 1
    if suffix == 'worker-times-out':
        limits.update(worker_ms=250)
    if suffix in EXPIRES:
        limits['client_ms'] = 2900
    replies, samples = [], {}
    with channel('127.0.0.12') as upstream, channel() as client, socket.socket() as listener:
        listener.bind(upstream.getsockname())
        listener.listen()
        peer = Peer(upstream, listener, case, fixture)
        route = dict(target(upstream, source='127.0.0.22'), validate=True, fixture_key=list(fixture.anchor))
        if suffix == 'query-work-limit':
            route['mode'] = 'tcp'
        if suffix == 'ecs-outside-eligible-scope':
            route['ecs'] = True
        views = [dict(clients='127.0.0.0/8', default=route)]
        if suffix == 'different-view-or-route':
            views = [dict(clients=ip + '/32', default=route) for ip in (LOCAL, '127.0.0.2')]
        if suffix == 'changed-trust-or-policy':
            # Independent private contexts with the same peer and leaf data,
            # one rooted in a different Ed25519 trust anchor.
            other = generate(case)
            evidence['other_anchor_sha256'] = sha(other.anchor)
            views = [dict(clients=LOCAL + '/32', default=route),
                     dict(clients='127.0.0.2/32', default=dict(route, fixture_key=list(other.anchor)))]
        initial = encode(dict(generation=1, zones=[zone(1, 41, 'local.example.net.')]))
        ident = 50000 + ordinal * 20
        with running(binary, views, data=initial, report=True, limits=limits) as server:
            client.connect(server.addr)

            def observe(row):
                phase = row['phase']
                replies.append(row)
                before = server.snapshot()
                samples[phase] = before
                last = 42 if suffix in EXPIRES or phase.startswith('new-authority') else 41
                client_ip = '127.0.0.2' if phase == 'target-context' else LOCAL
                row['local_client'] = client_ip
                row['local_authority'] = probe(
                    server, client_ip, ident + 10 + len(replies), f'192.0.2.{last}',
                    name='www.local.example.net.')
                quiet(upstream, .01)
                row['local_after'] = server.snapshot()
                require({k: v for k, v in row['local_after'].items() if k != 'budget'} ==
                        {k: v for k, v in before.items() if k != 'budget'},
                        'local authority changed resolver counters')
                return row

            def exchange(phase, **options):
                query = question(case, ident + len(replies), **options)
                return observe(peer.exchange(client, query, phase))

            if suffix in EXPIRES:
                query = question(case, ident)
                send(client, query)
                peer.hold()
                evidence['held_at_ns'] = peer.held_at_ns
                expiry = min(check['expiration'] for check in fixture.signature_checks)
                require(peer.held_at_ns < expiry * 10**9,
                        'proof expired before hold; exclude this capture')
                samples['held'] = server.snapshot()
                # Advance real wall time across the selected proof signature.
                time.sleep(max(0, expiry + 1.02 - time.time()))
                server.publish(encode(dict(generation=2, zones=[zone(2, 42, 'local.example.net.')])), 2)
                evidence['published_at_ns'] = time.time_ns()
                peer.release()
                observe(peer.drain(client, query, 'expired'))
                exchange('failure-repeat')
            elif suffix == 'one-caller-cancels':
                with socket.create_connection(server.addr, timeout=5) as first:
                    query = question(case, ident)
                    send(first, query, tcp=True)
                    peer.hold()
                    time.sleep(.6)
                    survivor = question(case, ident + 1)
                    send(client, survivor)
                    samples['shared'] = server.until(shared_lookups=1)
                    observe(peer.drain(first, query, 'cancelled', tcp=True))
                    peer.release()
                    observe(peer.drain(client, survivor, 'survivor'))
                exchange('warm')
            elif suffix == 'worker-times-out':
                query = question(case, ident)
                send(client, query)
                peer.hold()
                observe(peer.drain(client, query, 'timeout'))
                peer.release()
                exchange('backoff')
                time.sleep(1.1)
                exchange('foreground')
            elif suffix == 'wire-limit':
                exchange('udp-truncated', payload=512)
                query = question(case, ident + 1, payload=512)
                with socket.create_connection(server.addr, timeout=5) as tcp:
                    send(tcp, query, tcp=True)
                    observe(peer.drain(tcp, query, 'tcp-retry', tcp=True))
            elif suffix == 'client-metadata-and-diagnostic':
                exchange('cold')
                exchange('current-metadata', name=case['query']['qname'].upper(), do=False, ad=True)
                exchange('cd-inspection', cd=True, do=False)
            elif suffix in ('different-view-or-route', 'changed-trust-or-policy', 'ecs-outside-eligible-scope'):
                scoped = suffix == 'ecs-outside-eligible-scope'
                exchange('source-context', ecs='203.0.113.10' if scoped else None)
                with channel('127.0.0.2') as other:
                    other.connect(server.addr)
                    query = question(case, ident + 1, ecs='198.51.100.10' if scoped else None)
                    observe(peer.exchange(other, query, 'target-context'))
                exchange('source-warm', ecs='203.0.113.10' if scoped else None)
            elif suffix == 'authority-publication-changed':
                exchange('before-publication')
                data = encode(dict(generation=2, zones=[zone(2, 42, 'local.example.net.'),
                    dict(origin=APEX, primary='ns.' + APEX, serial=2,
                         records=[dict(name=case['query']['qname'], type='A',
                                                           value='192.0.2.48', ttl=60)])]))
                server.publish(data, 2)
                exchange('new-authority')
                exchange('new-authority-repeat')
            elif suffix == 'cd-bypass':
                exchange('unchecked', cd=True)
                exchange('checked')
                exchange('checked-warm')
            elif suffix == 'two-new-names':
                exchange('prime', name='absent.' + APEX)
                exchange('first-name')
                exchange('second-name', name='second-new.' + APEX)
            elif suffix in ('cleanup-and-foreground', 'eviction-and-expiry'):
                exchange('prime', name='absent.' + APEX)
                exchange('second-name')
                time.sleep(1.1)
                exchange('expired-foreground')
                exchange('warm', name='third-new.' + APEX)
            elif suffix in ('same-context', 'within-budgets', 'query-work-limit', 'entry-or-byte-or-zone-limit',
                            'partial-admission', 'covering-optout-synthesis'):
                exchange('prime', name='absent.' + APEX)
                exchange('new-name')
                exchange('repeat')
            else:
                exchange('cold')
                exchange('repeat')
            shutdown = server.stop()
            quiet(upstream)
            quiet(client)
    return dict(case=case['case_id'], process=server.identity, fixture=evidence, limits=limits,
                replies=replies, samples=samples, shutdown=shutdown, peer=peer.events)


def capture(binary, output):
    require_isolated_namespace()
    source = provenance('denial', binary)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(source, versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__), passes=[])
    for order, cases in orders(schedule()):
        rows = []
        with (output / (order + '.jsonl')).open('x') as stream:
            for ordinal, case in enumerate(cases):
                row = trial(binary, case, ordinal)
                stream.write(json.dumps(row) + '\n')
                stream.flush()
                rows.append(row)
                print(order, case['case_suffix'], [(r['phase'], r['rcode'], bool(r['flags'] & dns.flags.AD),
                                                  len(r['peer'])) for r in row['replies']], flush=True)
        report['passes'].append(dict(order=order, rows=rows))
    # The corpus row covers 501. Bracket both validation thresholds in
    # fresh daemons without changing the historical 26-question schedule.
    limit, = (case for case in schedule() if case['case_suffix'] == 'iteration-policy-limit')
    report['iteration_boundaries'] = []
    for order, counts in orders([0, 99, 100, 101, 499, 500, 501]):
        rows = [trial(binary, limit, index, iterations=count) for index, count in enumerate(counts)]
        report['iteration_boundaries'].append(dict(order=order, rows=rows))
    require(source == provenance('denial', binary), 'Q040 inputs changed during capture')
    require(all('local_authority' in reply and 'local_after' in reply and 'local_client' in reply
                for current in report['passes'] for row in current['rows'] for reply in row['replies']),
            'Q040 local authority controls are incomplete')
    (output / 'denial.json.gz').write_bytes(gzip.compress(encode(report), mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output)
