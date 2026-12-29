"""Replay signed Q027 and Q040 inputs against isolated pinned Technitium processes."""

import argparse
from dataclasses import replace
from functools import partial
import gzip
import json
import os
from pathlib import Path
import resource
import select
import subprocess
import time

import cryptography
import dns.dnssec
import dns.message
import dns.rcode
import dns.rdatatype

from capture_denial_bounds import fixture_for, fixtures
from capture_denial_corpus import query_for, records
from capture_signed_stale_ttl import signed_data
from capture_validation_lifetimes import signed_fixture, supplied
from policy_report_wire import record_sections
from validation_lifetime_cases import question
from compare_policy_lists import require
from denial_corpus_cases import ROOT, sha
from denial_corpus_fixture import generate, projection
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, quiet
from runtime_source import capture_runtime_source
from signed_original_cases import PHASES, REFERENCE, reads, schedule, sources
from signed_reference_window import check_window, timed_trial


def build(private, output):
    dotnet = private / 'dotnet/dotnet'
    os.environ.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(private / 'cli'),
                      NUGET_PACKAGES=str(private / 'packages'), DOTNET_CLI_TELEMETRY_OPTOUT='1',
                      DOTNET_NOLOGO='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false')
    require(subprocess.check_output([dotnet, '--version'], text=True).strip() == '10.0.405', 'SDK differs')
    for repo, expected in [('DnsServer', '9c16176002f17d88a255180d2668169411dc39e7'),
                           ('TechnitiumLibrary', 'e977ca5c56e0eda080b17fcd6eb4291c108be7db')]:
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=private / repo,
                                        text=True).strip() == expected, 'reference revision differs')
    src = output / 'src'
    src.mkdir()
    for name in ('ResolverValidation/ResolverValidation.csproj', 'ResolverSignedHost.cs'):
        (src / Path(name).name).write_bytes((ROOT / 'tools/reference' / name).read_bytes())
    with (output / 'build.log').open('wb') as log:
        subprocess.run([dotnet, 'build', 'ResolverValidation.csproj', '-c', 'Release', '-p:RestoreLockedMode=true',
                        '-p:Deterministic=true', '-p:EnableSourceLink=false', f'-p:PathMap={src}=/_/project',
                        f'-p:ReferenceBin={private}/DnsServer/DnsServerCore/bin/Release',
                        '-o', output / 'bin', '--disable-build-servers'], cwd=src, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=120)
    require(not (output / 'bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded dependency copied')
    provenance = json.loads((ROOT / REFERENCE).read_bytes())['provenance']
    (output / 'assemblies.json').write_text(json.dumps(provenance['assemblies']))
    return dotnet, output / 'bin/ResolverValidation.dll'


def serve(peer, request, fixture, code, asserted):
    raw, source = peer.recvfrom(65535)
    msg = dns.message.from_wire(raw)
    require(source[0] == '127.0.0.1' and len(msg.question) == 1 and
            not (msg.answer or msg.authority or msg.additional), 'unexpected upstream envelope')
    q = msg.question[0]
    key = q.name, q.rdtype
    reply = dns.message.make_response(msg, recursion_available=True)
    if msg.question == request.question:
        reply.answer.extend(fixture.answers)
        reply.authority.extend(fixture.authority)
        reply.set_rcode(dns.rcode.from_text(code))
        if asserted:
            reply.flags |= dns.flags.AD
    elif key in fixture.chain:
        reply.answer.extend(fixture.chain[key])
    else:
        reply.set_rcode(dns.rcode.SERVFAIL)
    wire = reply.to_wire()
    peer.sendto(wire, source)
    return dict(name=str(q.name).lower(), kind=dns.rdatatype.to_text(q.rdtype), rdclass=int(q.rdclass),
                flags=int(msg.flags), edns=msg.edns, ednsflags=int(msg.ednsflags), payload=msg.payload,
                options=[[int(o.otype), o.to_wire().hex()] for o in msg.options],
                rcode=dns.rcode.to_text(reply.rcode()), ad=bool(reply.flags & dns.flags.AD),
                query_sha256=sha(raw), reply_sha256=sha(wire))


def exchange(client, peer, phase, query, ident, fixture, code, asserted):
    request = query_for(query, ident)
    wire = request.to_wire()
    events = []
    before = time.time_ns()
    started = time.monotonic_ns()
    client.send(wire)
    while True:
        ready, _, _ = select.select([client, peer], [], [], 5)
        require(ready and len(events) <= 24, 'missing client reply or excess peer work')
        if peer not in ready:
            break
        events.append(serve(peer, request, fixture, code, asserted))
    raw = client.recv(65535)
    elapsed = time.monotonic_ns() - started
    after = time.time_ns()
    # The frozen empty-successor case uses GenericRdata. Require the exact
    # offending wire value before accepting a typed-parser error for this RR.
    opaque = [r for r in fixture.authority if isinstance(r[0], dns.rdata.GenericRdata)]
    msg = dns.message.from_wire(raw, continue_on_error=bool(opaque))
    if msg.errors:
        expected, = opaque
        error, = msg.errors
        _, authority, _ = record_sections(raw)
        index, = [i for i, rr in enumerate(authority) if rr.kind == dns.rdatatype.NSEC3
                  and rr.data == expected[0].to_wire()]
        rr = authority[index]
        require(isinstance(error.exception, dns.exception.FormError) and
                rr.owner + '.' == str(expected.name).lower() and rr.dns_class == expected.rdclass
                and len(authority) == len(msg.authority) + 1, 'unexpected malformed record')
        restored = expected.copy()
        restored.ttl = rr.ttl
        msg.authority.insert(index, restored)
    require(msg.id == ident and msg.question == request.question and not msg.additional,
            'reply does not match question')
    require(all(o.otype == dns.edns.EDE for o in msg.options), 'unexpected option')
    quiet(client, 0.01)
    quiet(peer, 0.01)
    return dict(phase=phase, query_sha256=sha(wire), reply_sha256=sha(raw), id=ident,
                flags=int(msg.flags), edns=msg.edns, ednsflags=int(msg.ednsflags), payload=msg.payload,
                ede=[int(o.code) for o in msg.options], answers=records(msg.answer), authority=records(msg.authority),
                elapsed_ns=elapsed, before_ns=before, after_ns=after, peer=events)


def trial(runner, output, index, item, data):
    group, label, profile = item
    folder = output / str(index)
    folder.mkdir()
    prime = data[0]
    key = prime.chain[dns.name.root, dns.rdatatype.DNSKEY][0][0]
    ds = dns.dnssec.make_ds(dns.name.root, key, 'SHA256')
    dotnet, driver = runner
    anchor = driver.parent / 'root-anchors.xml'
    require(prime.anchor == key.key, 'trust anchor differs')
    anchor.write_text(f'<TrustAnchor><KeyDigest><KeyTag>{ds.key_tag}</KeyTag><Algorithm>15</Algorithm>'
                      f'<DigestType>2</DigestType><Digest>{ds.digest.hex()}</Digest></KeyDigest></TrustAnchor>')
    replies = []
    with channel('127.0.0.12') as peer, channel() as client:
        cmd = ['taskset', '-c', str(min(os.sched_getaffinity(0))), dotnet, driver,
               os.environ['TDNS_STALE_PARENT_NETNS'], str(peer.getsockname()[1]), output / 'assemblies.json', group]
        client.connect(('127.0.0.1', 54058))
        # The host must see the single CPU selected by taskset. An inherited
        # .NET override would supersede that affinity and abort before startup.
        env = os.environ.copy()
        env.pop('DOTNET_PROCESSOR_COUNT', None)
        with subprocess.Popen(cmd, cwd=folder, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                require(select.select([proc.stdout], [], [], 8)[0], 'reference startup timed out')
                identity = json.loads(proc.stdout.readline())
                anchor.unlink()
                require(identity['pid'] == proc.pid, 'reference PID differs')
                for i, (phase, query) in enumerate(reads(group, profile)):
                    fixture = prime
                    asserted = False
                    code = 'NXDOMAIN'
                    second = None
                    late = None
                    if group == 'outage':
                        second = PHASES[i][1]
                        time.sleep(max(0, prime.generated + second + (0.4 if second == 5 else 0.1) - time.time()))
                        fixture = data[0 if second == 0 else 2 if second == 5 else 1]
                        code = 'SERVFAIL' if fixture is data[1] else 'NXDOMAIN' if fixture.authority else 'NOERROR'
                    elif group == 'corpus':
                        code = profile[0]['input_rcode']
                        asserted = profile[0]['case_suffix'] == 'ad-only-peer-assertion'
                    elif group == 'positive':
                        code = 'NOERROR'
                        if phase in ('aged', 'expired'):
                            time.sleep(1.1 if phase == 'aged' else 4.1)
                    elif phase in ('aged', 'expired'):
                        time.sleep(1.1 if phase == 'aged' else 2.1)
                    elif profile['value'] in ('inception', 'expiration'):
                        second = 0
                        if phase == 'cold':
                            if profile['value'] == 'expiration':
                                late = profile.get('late', False)
                            offset = 0.51 if late else 0.01
                            time.sleep(max(0, prime.generated + offset - time.time()))
                    reply = exchange(client, peer, phase, query, 50000 + 10 * index + i, fixture, code, asserted)
                    if second is not None:
                        check_window(reply, prime.generated + second, late=late)
                    replies.append(reply)
            finally:
                anchor.unlink(missing_ok=True)
                if proc.poll() is None:
                    proc.stdin.write(b'stop\n')
                    proc.stdin.flush()
                require(proc.wait(8) == 0, 'reference host failed')
    chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
             for (name, kind), pair in prime.chain.items()}
    row = dict(group=group, label=label, identity=identity, exit_code=proc.returncode, generated=prime.generated,
               anchor=sha(prime.anchor), chain=chain, signatures=prime.signature_checks, replies=replies)
    if group == 'corpus':
        active = {v for section in [*chain.values(), records(prime.answers), records(prime.authority)]
                  for rr in section if rr['kind'] == 'RRSIG' for v in rr['rdata_sha256']}
        row.update(answers=records(prime.answers), authority=records(prime.authority),
                   answer_data=projection(prime.answers), authority_data=projection(prime.authority))
        row['signatures'] = [s for s in prime.signature_checks if s['signature_sha256'] in active]
    elif group == 'positive':
        row.update(supplied=records(prime.answers), authority=[])
    elif group == 'outage':
        section = prime.answers or prime.authority
        row.update(supplied=records(section), data=projection(section), replacement=records(data[2].answers),
                   fresh=projection(data[2].answers))
    else:
        row.update(supplied=records(prime.authority), authority=projection(prime.authority))
    return row


def trials(runner, output, start, order):
    """Keep paired DS and chain controls together across retries of timed reads."""
    wrong = 'same-leaf-wrong-or-changed-ds'
    pair = generate(next(p[0] for g, _, p in order if g == 'corpus' and p[0]['case_suffix'] == wrong), 'base')
    boundaries = ('inception', 'expiration')
    controls = fixtures([p for g, _, p in order if g == 'bounds' and p['value'] not in boundaries])
    for index, item in enumerate(order, start):
        group, label, profile = item
        run = partial(trial, runner, output, index, item)
        if group == 'outage':
            row, _ = timed_trial(output, index, label, partial(signed_data, profile), run)
            yield row
        elif group == 'bounds' and profile['value'] in boundaries:
            def prepare(second, profile=profile):
                return (fixture_for(profile, now=second),)

            row, _ = timed_trial(output, index, label, prepare, run)
            yield row
        elif group == 'bounds':
            yield run((next(controls),))
        elif group == 'positive':
            kind, ttls = profile
            fixture, windows = signed_fixture(kind)
            yield run((supplied(fixture, windows, question(kind, ttls), ttls),))
        elif profile[0]['case_suffix'] == wrong:
            yield run((pair,))
        elif profile[0]['case_suffix'] == 'anchored-valid':
            yield run((replace(pair, chain=pair.chain | pair.parent_control),))
        else:
            yield run((generate(*profile),))


def capture(private, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    bound = sources(commit, True)
    output.mkdir(parents=True, exist_ok=False)
    runner = build(private, output)
    driver = sha(runner[1].read_bytes())
    runtime_source = capture_runtime_source(ROOT, commit)
    profiles = list(schedule())
    rows = []
    with (output / 'trials.jsonl').open('x') as log:
        for order in (profiles, profiles[::-1]):
            for row in trials(runner, output, len(rows), order):
                log.write(json.dumps(row) + '\n')
                log.flush()
                rows.append(row)
    require(sources(commit, True) == bound and driver == sha(runner[1].read_bytes())
            and runtime_source == capture_runtime_source(ROOT, commit), 'collector or candidate changed')
    report = dict(schema=1, source_commit=commit, sources=bound, rows=rows,
                  runtime_source=runtime_source, driver_sha256=driver,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__))
    wire = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(wire, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    capture(args.private.resolve(), args.output.resolve())
