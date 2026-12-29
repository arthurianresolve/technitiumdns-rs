"""Repeat the Q040 lifetime matrix with reporting off and a live local authority."""

import argparse
from dataclasses import replace
import gzip
import json
from pathlib import Path
import subprocess
import time

import cryptography
import dns.name
from dns.rdatatype import NS

from background_cases import CONTROL
from capture_denial_bounds import fixture_for, fixtures
from capture_denial_corpus import exchange, records
from committed_sources import source_digests
from compare_policy_lists import require
from denial_bound_cases import APEX, INPUTS, QUESTION, ROOT, schedule, sha
from denial_corpus_fixture import projection
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, quiet, receive, send, target
from runtime_source import capture_runtime_source
from signed_reference_window import check_window, timed_trial


def trial(binary, profile, index, fixture):
    fallback = {(dns.name.from_text(n), NS): [] for n in (QUESTION['name'], APEX, 'example.', '.')}
    served = replace(fixture, chain=fixture.chain | fallback)
    replies, processes = [], []
    zone = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                records=[dict(name=n + '.', type='A', value='192.0.2.77', ttl=60)
                         for n in ('ns.control.test', CONTROL)])
    with channel('127.0.0.12') as peer:
        route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(fixture.anchor))
        views = [dict(clients='127.0.0.1/32', default=route)]
        with daemon(None, views=views, binary=binary, processes=processes, zone=zone, entries=1,
                    validation_reuse_entries=0, validation_reuse_bytes=65536) as (client, _):
            proc, = processes
            require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong daemon')
            boundary = profile['value'] in ('inception', 'expiration')
            if boundary:
                # The signed second starts after daemon startup and key generation.
                time.sleep(max(0, fixture.generated - time.time()))
            started = time.monotonic_ns()
            phases = ['cold', 'repeat', 'aged', 'expired'] if profile['value'] == 3 else ['cold', 'repeat']
            for offset, phase in enumerate(phases):
                if phase in ('aged', 'expired'):
                    time.sleep(1.1 if phase == 'aged' else 2.1)
                elapsed = time.monotonic_ns() - started
                before = time.time_ns()
                ident = 47000 + 4 * index + offset
                reply = exchange(client, peer, dict(input_rcode='NXDOMAIN', case_suffix='bounds'), served,
                                 phase, QUESTION, ident)
                after = time.time_ns()
                if boundary:
                    check_window(dict(phase=phase, before_ns=before, after_ns=after), fixture.generated)
                control = receive(client, send(client, CONTROL, ident + 1000))
                quiet(peer, 0.01)
                replies.append(dict(reply, offset_ns=elapsed, before_ns=before, after_ns=after,
                                    local_sha256=sha(bytes.fromhex(control['response_hex']))))
    chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
             for (name, kind), pair in fixture.chain.items()}
    return dict(profile=profile, pid=proc.pid, exit_code=proc.returncode, generated=fixture.generated,
                anchor=sha(fixture.anchor), chain=chain, signatures=fixture.signature_checks,
                authority=projection(fixture.authority), supplied=records(fixture.authority), replies=replies)


def trials(binary, output, start, order):
    """Retry only a missed UTC window, preserving the shared NSEC3 chain controls."""
    controls = fixtures([p for p in order if p['value'] not in ('inception', 'expiration')])
    for index, profile in enumerate(order, start):
        if profile['value'] not in ('inception', 'expiration'):
            yield trial(binary, profile, index, next(controls))
            continue

        def run(fixture):
            # Keep diagnostics in the same private layout as the reference host.
            (output / str(index)).mkdir()
            return trial(binary, profile, index, fixture)

        row, _ = timed_trial(output, index, profile['kind'] + '/' + profile['value'],
                             lambda second: fixture_for(profile, now=second), run)
        yield row


def capture(binary, output):
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = (*INPUTS, 'tools/reference/capture_integrated_bounds.py', 'tools/reference/background_cases.py',
             'tools/reference/signed_reference_window.py', 'tools/reference/committed_sources.py',
             'tools/reference/stale_ttl_cases.py', 'tools/reference/compare_resolver_sharing.py',
             'tools/reference/compare_resolver_stale.py', 'tools/reference/policy_report_wire.py')
    inputs = source_digests(ROOT, commit, paths)
    build = audit(binary.parent)
    require(build['runtime_source'] == capture_runtime_source(ROOT, commit) and
            build['binary_sha256'] == sha(binary.read_bytes()) and
            all(sha((ROOT / p).read_bytes()) == d for p, d in inputs.items()), 'daemon or inputs differ')
    output.mkdir(parents=True, exist_ok=False)
    profiles = list(schedule())
    rows = []
    with (output / 'trials.jsonl').open('x') as log:
        for order in (profiles, profiles[::-1]):
            for row in trials(binary, output, len(rows), order):
                log.write(json.dumps(row) + '\n')
                log.flush()
                rows.append(row)
    require(audit(binary.parent) == build and all(sha((ROOT / p).read_bytes()) == d for p, d in inputs.items()),
            'capture inputs changed')
    record = dict(schema=1, source_commit=commit, sources=inputs, build=build, rows=rows,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__))
    wire = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(wire, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output.resolve())
