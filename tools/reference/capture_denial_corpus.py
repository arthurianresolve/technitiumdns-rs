"""Run the signed ordinary-denial corpus against a fixture-root daemon on isolated loopback."""

import argparse
from dataclasses import replace
import gzip
import json
from pathlib import Path
import select
import subprocess
import time

import cryptography
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from compare_policy_lists import require
from denial_corpus_cases import ROOT, CASE, PLAN, PLAN_SHA, BUILD_SHA, cases, identity, sha, sources, steps
from denial_corpus_fixture import fixture_plan, generate, projection
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, quiet, target
from runtime_source import same_runtime_source, validate_runtime_source


def query_for(query, ident):
    flags = dns.flags.RD
    if query['cd']:
        flags |= dns.flags.CD
    if query['ad']:
        flags |= dns.flags.AD
    return dns.message.make_query(query['name'], query['kind'], flags=flags, id=ident,
                                  use_edns=0, want_dnssec=query['do'], payload=1232)


def records(section):
    return [dict(owner=str(r.name).lower(), kind=dns.rdatatype.to_text(r.rdtype),
                 rdclass=int(r.rdclass), ttl=r.ttl,
                 rdata_sha256=sorted(sha(item.to_digestable()) for item in r)) for r in section]


def serve(peer, request, case, fixture):
    wire, source = peer.recvfrom(65535)
    msg = dns.message.from_wire(wire)
    require(source[0] == '127.0.0.22' and len(msg.question) == 1 and
            not (msg.answer or msg.authority or msg.additional), 'unexpected upstream envelope')
    q = msg.question[0]
    key = q.name, q.rdtype
    response = dns.message.make_response(msg, recursion_available=True)
    if msg.question == request.question:
        response.answer.extend(fixture.answers)
        response.authority.extend(fixture.authority)
        response.set_rcode(dns.rcode.from_text(case['input_rcode']))
        if case['case_suffix'] == 'ad-only-peer-assertion':
            response.flags |= dns.flags.AD
    elif key in fixture.chain:
        response.answer.extend(fixture.chain[key])
    else:
        require(q.rdtype == dns.rdatatype.NS and case['case_suffix'] in
                ('same-leaf-wrong-or-changed-ds', 'ad-only-peer-assertion'), 'unexpected fallback')
        response.set_rcode(dns.rcode.SERVFAIL)
    reply = response.to_wire()
    peer.sendto(reply, source)
    return dict(name=str(q.name).lower(), kind=dns.rdatatype.to_text(q.rdtype), rdclass=int(q.rdclass),
                flags=int(msg.flags), edns=msg.edns, ednsflags=int(msg.ednsflags), payload=msg.payload,
                options=[[int(o.otype), o.to_wire().hex()] for o in msg.options],
                rcode=dns.rcode.to_text(response.rcode()), ad=bool(response.flags & dns.flags.AD),
                query_sha256=sha(wire), reply_sha256=sha(reply))


def exchange(client, peer, case, fixture, phase, query, ident):
    request = query_for(query, ident)
    wire = request.to_wire()
    events = []
    # Unsupported NSEC3 parameters exercise the default 10 s client deadline.
    # Allow the daemon to return its timeout diagnostic before the harness expires.
    wait = 12 if case['case_suffix'] == 'unknown-algorithm-or-flags' and phase == 'cold' else 6
    start = time.monotonic_ns()
    client.send(wire)
    while True:
        ready, _, _ = select.select([client, peer], [], [], wait)
        require(ready and len(events) <= 16, 'missing client reply or excess upstream work')
        if peer not in ready:
            break
        events.append(serve(peer, request, case, fixture))
    data = client.recv(65535)
    elapsed = time.monotonic_ns() - start
    response = dns.message.from_wire(data)
    require(response.id == ident and response.question == request.question and not response.additional,
            'client question, ID or additional records differ')
    require(all(o.otype == dns.edns.EDE for o in response.options), 'unexpected client option')
    quiet(peer, 0.01)
    quiet(client, 0.01)
    return dict(phase=phase, query_sha256=sha(wire), reply_sha256=sha(data), id=response.id,
                flags=int(response.flags), edns=response.edns, ednsflags=int(response.ednsflags),
                payload=response.payload, ede=[int(o.code) for o in response.options],
                answers=records(response.answer), authority=records(response.authority),
                elapsed_ns=elapsed, peer=events)


def trial(binary, case, variant, fixture, ordinal):
    processes = []
    with channel('127.0.0.12') as peer:
        route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(fixture.anchor))
        views = [dict(clients='127.0.0.1/32', default=route)]
        with daemon(None, views=views, binary=binary, processes=processes) as (client, _):
            proc, = processes
            pid = proc.pid
            start = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
            process = sha(f'{pid}:{start}'.encode())
            require(Path(f'/proc/{pid}/exe').samefile(binary),
                    'launched daemon differs')
            rows = [exchange(client, peer, case, fixture, phase, question, 43000 + 4 * ordinal + i)
                    for i, (phase, question) in enumerate(steps(case))]
    chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
             for (name, kind), pair in fixture.chain.items()}
    active_signatures = {digest for section in [*chain.values(), records(fixture.answers), records(fixture.authority)]
                         for rr in section if rr['kind'] == 'RRSIG' for digest in rr['rdata_sha256']}
    checks = [check for check in fixture.signature_checks if check['signature_sha256'] in active_signatures]
    require(len(checks) == len(active_signatures), 'signature validation witness missing')
    return dict(id=identity(case, variant), process=process, exit_code=proc.returncode,
                anchor_sha256=sha(fixture.anchor), generated=fixture.generated,
                signature_checks=checks, chain=chain, answers=records(fixture.answers),
                authority=records(fixture.authority), answer_data=projection(fixture.answers),
                authority_data=projection(fixture.authority), exchanges=rows)


def pass_rows(binary, order):
    # The paired DS control changes just the parent RRset between two fresh processes.
    pair = generate(next(c for c, v in order if c['case_suffix'] == 'same-leaf-wrong-or-changed-ds'), 'base')
    for ordinal, (case, variant) in enumerate(order):
        if case['case_suffix'] == 'same-leaf-wrong-or-changed-ds':
            fixture = pair
        elif case['case_suffix'] == 'anchored-valid':
            fixture = replace(pair, chain=pair.chain | pair.parent_control)
        else:
            fixture = generate(case, variant)
        yield trial(binary, case, variant, fixture, ordinal)


def capture(args):
    require_isolated_namespace()
    binary = args.binary.resolve()
    raw = args.build.read_bytes()
    require(sha(raw) == BUILD_SHA and sha(PLAN.read_bytes()) == PLAN_SHA, 'build or workload changed')
    build = json.loads(raw)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    require(build['binary_sha256'] == sha(binary.read_bytes()) and
            same_runtime_source(ROOT, build['source_commit'], commit), 'daemon build differs')
    order = list(cases())
    plan = {identity(c, v): fixture_plan(c, v) for c, v in order}
    require(json.loads(PLAN.read_bytes()) == json.loads(json.dumps(plan)), 'frozen fixture plan differs')
    inputs = sources()
    require(all(sha(subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)) == digest
                for path, digest in inputs.items()), 'capture sources differ from the committed harness')
    record = dict(schema=1, case=CASE, source_commit=commit, sources=inputs, build=build,
                  daemon_sha256=build['binary_sha256'], runtime_source=build['runtime_source'],
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__),
                  passes=[])
    args.output.mkdir(parents=True, exist_ok=False)
    for label, sequence in [('forward', order), ('reverse', order[::-1])]:
        rows = []
        with (args.output / (label + '.jsonl')).open('x') as log:
            for row in pass_rows(binary, sequence):
                log.write(json.dumps(row) + '\n')
                log.flush()
                rows.append(row)
        record['passes'].append(dict(order=label, rows=rows))
    require(record['sources'] == sources() and sha(binary.read_bytes()) == build['binary_sha256'],
            'capture source or binary changed during replay')
    data = json.dumps(record, separators=(',', ':'), sort_keys=True).encode()
    (args.output / 'report.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('binary', 'build', 'output'):
        parser.add_argument('--' + option, type=Path, required=True)
    capture(parser.parse_args())
