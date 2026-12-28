"""MI-021. Retry a rejected unsolicited ECS leaf with a new unscoped signed answer."""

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
import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, NS

from capture_authority_handoff import encode, probe, request, running, send, zone
from capture_insecure_child import settled
from capture_validation_lifetimes import await_signal_handlers
from compare_policy_lists import require
from independent_dnssec import LEAF, ZONES, chain, generate, verify
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, quiet
from verify_iterative_recovery import ROOT, original, sha, validate


def answer(index, query, records, unsolicited):
    """Serve only the expected delegation, key or leaf from each authority."""
    q, = query.question
    require(q.rdclass == 1 and not query.flags & (dns.flags.QR | dns.flags.RD | dns.flags.CD)
            and query.ednsflags == dns.flags.DO and not query.options, 'unexpected iterative query flags')
    result = dns.message.make_response(query)
    result.flags |= dns.flags.AA
    if q.rdtype == NS and index < 3 and q.name == ZONES[index + 1]:
        result.flags &= ~dns.flags.AA
        host = 'ns.' + str(q.name)
        result.authority.append(dns.rrset.from_text(q.name, 60, 'IN', 'NS', host))
        result.additional.append(dns.rrset.from_text(host, 60, 'IN', 'A', f'127.0.0.{13 + index}'))
    elif (q.rdtype == DNSKEY and q.name == ZONES[index] or
          q.rdtype == DS and index < 3 and q.name == ZONES[index + 1]):
        result.answer.extend(records[q.name, q.rdtype])
    else:
        require(index == 3 and q.name == LEAF and q.rdtype == A, 'unexpected iterative lookup')
        result.answer.extend(records[LEAF, A])
        if unsolicited:
            result.use_edns(payload=1232, options=[dns.edns.ECSOption('198.51.100.0', 24, 24)])
    return result


def exchange(client, ident, peers, data, unsolicited, now):
    query = request(str(LEAF), ident, do=True)
    send(client, query)
    path, leaves = [], []
    while True:
        ready = select.select([client, *peers], [], [], 5)[0]
        require(ready and len(path) <= 16, 'missing or excessive iterative traffic')
        for sock in (sock for sock in ready if sock != client):
            wire, source = sock.recvfrom(65535)
            require(source[0] == '127.0.0.22', 'iterative source changed')
            upstream = dns.message.from_wire(wire)
            response = answer(peers[sock], upstream, data, unsolicited)
            raw = response.to_wire()
            sent = dns.message.from_wire(raw)
            require(upstream.is_response(sent) and len(raw) <= 1232, 'invalid iterative response')
            q, = upstream.question
            path.append([f'{sock.getsockname()[0]}:53', str(q.name), int(q.rdtype)])
            if q.rdtype == A:
                verify(sent.answer, LEAF, data, now)
                expected = [dns.edns.ECSOption('198.51.100.0', 24, 24)] if unsolicited else []
                require(list(sent.options) == expected, 'serialized leaf ECS differs')
                leaves.append(dict(address=sent.answer[0][0].address, signature=sha(sent.answer[1][0].to_wire()),
                                  options=[[int(o.otype), o.to_wire().hex()] for o in sent.options]))
            sock.sendto(raw, source)
        if client in ready:
            break
    response = dns.message.from_wire(client.recv(65535))
    require(query.is_response(response) and response.question == query.question and
            not response.options and not response.additional and not response.authority and
            not response.flags & dns.flags.TC, 'unexpected client reply')
    if response.answer:
        verify(response.answer, LEAF, data, now)
        require(tuple(response.answer) == data[LEAF, A], 'unexpected signed leaf')
    return dict(id=response.id, client=client.getsockname()[0], peer=path, leaves=leaves,
                signature=sha(response.answer[1][0].to_wire()) if response.answer else None,
                flags=int(response.flags), ednsflags=int(response.ednsflags),
                address=response.answer[0][0].address if response.answer else None,
                ttl=[rr.ttl for rr in response.answer], types=[int(rr.rdtype) for rr in response.answer])


def trial(binary, spec, validate):
    now = int(time.time())
    anchor, cases = generate(spec, now, scoped_leaves=[('repaired', '192.0.2.2', 60)])
    for name in ('signed', 'repaired'):
        require(chain(cases[name], anchor, now) == 'secure', 'independent fixture validation failed')
    with ExitStack() as stack:
        peers = {}
        for index in range(len(ZONES)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((f'127.0.0.{12 + index}', 53))
            peers[sock] = index
        route = dict(mode='iterative', roots=['127.0.0.12'], validate=validate,
                     fixture_key=list(anchor), source='127.0.0.22')
        local = encode(dict(generation=1, zones=[zone(1, 41, 'local.example.net.')]))
        daemon = stack.enter_context(running(binary, [dict(clients='127.0.0.0/8', default=route)],
                                    data=local, report=True, limits=dict(failure_secs=1)))
        await_signal_handlers(daemon.process)
        first, second = [stack.enter_context(channel(q['client_source'])) for q in spec['queries']]
        for sock in (first, second):
            sock.connect(daemon.addr)
        replies = []
        for index, client in enumerate((first, second, second, first)):
            if index == 2:
                time.sleep(1.05)
            row = exchange(client, spec['first_id'] + index, peers,
                           cases['signed' if index < 2 else 'repaired'], index < 2, now)
            row['state'], _ = settled(daemon)
            row['local'] = probe(daemon, '127.0.0.1', 50300 + index, '192.0.2.41',
                                 name='www.local.example.net.')
            replies.append(row)
        stopped = daemon.stop()
        for sock in (*peers, first, second):
            quiet(sock)
        return dict(validation=validate, process=daemon.identity, anchor=sha(anchor),
                    replies=replies, shutdown=stopped)


def capture(stock, output):
    """Run both validation orders against a frozen daemon and freshly signed zones."""
    require_isolated_namespace()
    spec, reference = original()
    build = audit(stock)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()

    def clean():
        require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all',
                                             '--', 'tools/reference'], cwd=ROOT),
                'commit recovery tools before capture')
        return subprocess.check_output(['git', 'rev-parse', 'HEAD:tools/reference'], cwd=ROOT, text=True).strip()

    tools = clean()
    result = dict(schema=1, case=spec['case'], source_commit=commit, build=build, tools_tree=tools,
                  original_sha256=reference, parent=os.environ['TDNS_STALE_PARENT_NETNS'],
                  namespace=os.readlink('/proc/self/ns/net'), dnspython=dns.__version__,
                  cryptography=cryptography.__version__,
                  trials=[trial(stock / 'tdnsd', spec, mode) for mode in (False, True, True, False)])
    result['sources'] = sorted({path.relative_to(ROOT).as_posix() for module in list(sys.modules.values())
                                if getattr(module, '__file__', None) and
                                (path := Path(module.__file__).resolve()).is_relative_to(ROOT / 'tools/reference')})
    require(tools == clean() and audit(stock) == build, 'recovery tools or executable changed')
    print(validate(result))
    with output.open('xb') as stream:
        stream.write(gzip.compress(encode(result), mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    capture(args.stock.resolve(), args.output.resolve())
