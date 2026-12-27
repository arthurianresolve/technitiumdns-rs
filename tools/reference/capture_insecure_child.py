"""Capture parent-authenticated insecure-child completion in isolated iterative daemons."""

import argparse
from contextlib import ExitStack
import gzip
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

import cryptography
import dns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from capture_authority_handoff import encode, probe, running, send, zone
from capture_denial_corpus import records
from capture_validation_lifetimes import await_signal_handlers
from compare_policy_lists import require
from insecure_child_cases import ROOT, INPUTS_SHA, inputs, orders, sha, sources
from insecure_child_fixture import Fixture
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import quiet


def settled(server):
    """Retain busy/unavailable observations while waiting for sampled work to drain."""
    samples = []
    deadline = time.monotonic() + 3
    while True:
        sample = server.snapshot()
        samples.append(sample)
        if sample['budget']['quiescent'] == 'true':
            return sample, samples
        require(time.monotonic() < deadline, 'insecure-child work did not become quiescent')
        time.sleep(.005)


def trial(binary, profile, order, ordinal, plan):
    fixture = Fixture(profile, plan)
    events, replies = [], []
    with ExitStack() as stack:
        peers = {}
        for role, address in plan['roles'].items():
            peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            peer.bind((address, 53))
            peers[peer] = role
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.bind(('127.0.0.1', 0))
        route = dict(mode='iterative', roots=[plan['roles']['root']], validate=True,
                     source=plan['source'], fixture_key=list(fixture.anchor))
        authority = encode(dict(generation=1, zones=[zone(1, 41, 'local.example.net.')]))
        server = stack.enter_context(running(binary, [dict(clients='127.0.0.0/8', default=route)],
                         data=authority, report=True, limits=plan['limits']))
        await_signal_handlers(server.process)
        client.connect(server.addr)
        initial, initial_observations = settled(server)
        for index, (phase, cd) in enumerate(zip(plan['phases'], order['cd'], strict=True)):
            query = dns.message.make_query(plan['question']['name'], plan['question']['kind'],
                                           id=51000 + 20 * ordinal + index, want_dnssec=True,
                                           use_edns=0, payload=1232)
            if cd:
                query.flags |= dns.flags.CD
            first = len(events)
            send(client, query)
            while True:
                ready = select.select([client, *peers], [], [], 8)[0]
                require(ready and len(events) - first <= 64, 'missing bounded insecure-child response')
                for peer in [sock for sock in ready if sock != client]:
                    raw, source = peer.recvfrom(65535)
                    require(source[0] == plan['source'], 'wrong iterative upstream source')
                    request = dns.message.from_wire(raw)
                    result = fixture.response(peers[peer], request)
                    wire = result.to_wire()
                    require(len(wire) <= max(512, request.payload), 'controlled response exceeds UDP capacity')
                    peer.sendto(wire, source)
                    question, = request.question
                    events.append(dict(role=peers[peer], name=str(question.name),
                        kind=dns.rdatatype.to_text(question.rdtype), rdclass=int(question.rdclass),
                        source=source[0], flags=int(request.flags), ednsflags=int(request.ednsflags),
                        options=[[int(option.otype), option.to_wire().hex()] for option in request.options],
                        query_sha256=sha(raw), response_sha256=sha(wire), wire_bytes=len(wire),
                        response_flags=int(result.flags), response_rcode=dns.rcode.to_text(result.rcode()),
                        answer=records(result.answer), authority=records(result.authority),
                        additional=records(result.additional)))
                if client in ready:
                    break
            raw = client.recv(65535)
            result = dns.message.from_wire(raw)
            require(result.id == query.id and result.question == query.question, 'insecure-child client identity differs')
            before, sample_observations = settled(server)
            control = probe(server, '127.0.0.1', 55000 + ordinal * 20 + index,
                            plan['local_authority']['address'], name=plan['local_authority']['owner'])
            after, after_local_observations = settled(server)
            replies.append(dict(phase=phase, cd=cd, id=result.id, name=str(result.question[0].name),
                flags=int(result.flags), rcode=dns.rcode.to_text(result.rcode()),
                query_sha256=sha(query.to_wire()), response_sha256=sha(raw),
                ednsflags=int(result.ednsflags), ede=[int(option.code) for option in result.options
                                                     if option.otype == 15],
                answer=records(result.answer), authority=records(result.authority),
                additional=records(result.additional), peer=events[first:], sample=before,
                sample_observations=sample_observations, local_authority=control,
                local_client='127.0.0.1', after_local=after,
                after_local_observations=after_local_observations))
        shutdown = server.stop()
        for peer in peers:
            quiet(peer)
        quiet(client)
    return dict(profile=profile['id'], process=server.identity, generated=fixture.generated,
                anchor_sha256=sha(fixture.anchor), witnesses=fixture.witnesses,
                initial=initial, initial_observations=initial_observations,
                replies=replies, peer=events, shutdown=shutdown)


def capture(binary, output):
    require_isolated_namespace()
    require((dns.__version__, cryptography.__version__) == ('2.9.2', '51.0.1'),
            'insecure-child fixture dependency versions differ')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source = sources(commit, current=True)
    loaded = {Path(module.__file__).resolve().relative_to(ROOT).as_posix()
              for module in list(sys.modules.values()) if getattr(module, '__file__', None)
              and Path(module.__file__).resolve().is_relative_to(ROOT / 'tools/reference')}
    require(loaded <= set(source), 'insecure-child loaded an unbound local dependency')
    build = audit(binary.parent)
    plan = inputs()
    record = dict(schema=1, case=plan['case'], role='insecure-child', source_commit=commit,
                  build=build, inputs_sha256=INPUTS_SHA, sources=source,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__),
                  namespace=dict(parent=os.environ['TDNS_STALE_PARENT_NETNS'],
                                 child=os.readlink('/proc/self/ns/net')), passes=[])
    output.mkdir(parents=True, exist_ok=False)
    for order, profiles in orders(plan):
        rows = []
        with (output / (order['name'] + '.jsonl')).open('x') as stream:
            for ordinal, profile in enumerate(profiles):
                row = trial(binary, profile, order, ordinal, plan)
                stream.write(json.dumps(row) + '\n')
                stream.flush()
                rows.append(row)
                print(order['name'], profile['id'], [(reply['phase'], reply['rcode'],
                       len(reply['peer'])) for reply in row['replies']], flush=True)
        record['passes'].append(dict(order=order['name'], rows=rows))
    require(source == sources(commit, current=True) and audit(binary.parent) == build,
            'insecure-child producer or build changed during capture')
    (output / 'report.json.gz').write_bytes(gzip.compress(encode(record), mtime=0))
    print(output / 'report.json.gz')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output.resolve())
