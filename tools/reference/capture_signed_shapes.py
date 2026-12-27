"""Pair signed MX and CNAME-to-AAAA outages with identical material on both resolvers."""

import argparse
from dataclasses import replace
import gzip
import json
from pathlib import Path
import resource
import subprocess
import time

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.name
import dns.rrset
from dns.rdatatype import DNSKEY, DS

from capture_denial_corpus import exchange
from capture_signed_original import build, trial
from compare_policy_lists import require
from denial_bound_cases import APEX, QUESTION
from denial_corpus_cases import ROOT, sha
from denial_corpus_fixture import Fixture, rr
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, target
from runtime_source import capture_runtime_source
from signed_original_cases import PHASES, sources


def profile(kind):
    return dict(kind=kind, question=dict(QUESTION, kind='AAAA' if kind == 'alias' else 'MX'),
                limits=dict(stale_secs=20, stale_wait_ms=500, stale_retry_secs=10, failure_secs=1, stale_reply_ttl=2))


def signed(kind):
    now = int(time.time())
    zones = [dns.name.from_text(name) for name in ('.', 'example.', APEX)]
    keys = {zone: Ed25519PrivateKey.generate() for zone in zones}
    sets = {z: dns.rrset.from_rdata(z, 60, dns.dnssec.make_dnskey(k.public_key(), 'ED25519'))
            for z, k in keys.items()}
    checks = []

    def sign(zone, data):
        sig = dns.dnssec.sign(data, keys[zone], zone, sets[zone][0], inception=now - 60, expiration=now + 3600)
        proof = dns.rrset.from_rdata(data.name, data.ttl, sig)
        dns.dnssec.validate(data, proof, sets, now=now)
        checks.append(dict(owner=str(data.name), signer=str(zone), kind=dns.rdatatype.to_text(data.rdtype),
                           verdict='valid', inception=sig.inception, expiration=sig.expiration,
                           original_ttl=sig.original_ttl, signature_sha256=sha(sig.to_digestable())))
        return [data, proof]

    chain = {(z, DNSKEY): sign(z, sets[z]) for z in zones}
    for child in zones[1:]:
        data = dns.rrset.from_rdata(child, 60, dns.dnssec.make_ds(child, sets[child][0], 'SHA256'))
        chain[child, DS] = sign(child.parent(), data)
    base = Fixture(sets[dns.name.root][0].key, chain, [], [], now, checks, None)

    def answer(index, ttl):
        name = QUESTION['name']
        destination = f'target{index}.' + APEX
        records = ([rr(name, 'CNAME', destination), rr(destination, 'AAAA', f'2001:db8::{index}')]
                   if kind == 'alias' else [rr(name, 'MX', '10 ' + destination)])
        result = []
        for record in records:
            record.ttl = ttl
            result.extend(sign(zones[-1], record))
        return replace(base, answers=result)

    return answer(1, 1), base, answer(2, 20)


def candidate(binary, data, config, index):
    replies, processes = [], []
    with channel('127.0.0.12') as peer:
        route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(data[0].anchor))
        views = [dict(clients='127.0.0.1/32', default=route)]
        with daemon(None, views=views, binary=binary, processes=processes, **config['limits']) as (client, _):
            proc, = processes
            require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong candidate')
            start = time.time_ns()
            for offset, (phase, second) in enumerate(PHASES):
                delay = {0: 0.1, 2: 2.1, 3: 3.3, 4: 4.5, 5: 5.7}[second]
                time.sleep(max(0, start / 10**9 + delay - time.time()))
                selected = data[0 if second == 0 else 2 if second == 5 else 1]
                code = 'SERVFAIL' if selected is data[1] else 'NOERROR'
                before = time.time_ns()
                reply = exchange(client, peer, dict(input_rcode=code, case_suffix='shapes'), selected,
                                 phase, config['question'], 50000 + 10 * index + offset)
                replies.append(dict(reply, before_ns=before, after_ns=time.time_ns()))
    return dict(pid=proc.pid, exit_code=proc.returncode, start_ns=start, replies=replies)


def capture(private, binary, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    inputs = sources(commit, True)
    source = 'tools/reference/capture_signed_shapes.py'
    inputs[source] = sha(subprocess.check_output(['git', 'show', commit + ':' + source], cwd=ROOT))
    stock = audit(binary.parent)
    require(stock['binary_sha256'] == sha(binary.read_bytes()) and
            stock['runtime_source'] == capture_runtime_source(ROOT, commit) and
            sha((ROOT / source).read_bytes()) == inputs[source], 'candidate or collector differs')
    output.mkdir(parents=True, exist_ok=False)
    runner = build(private, output)
    rows = []
    with (output / 'trials.jsonl').open('x') as log:
        for index, kind in enumerate(('alias', 'mx', 'mx', 'alias')):
            config = profile(kind)
            time.sleep(1.02 - time.time() % 1)
            data = signed(kind)
            row = trial(runner, output, index, ('outage', kind, config), data)
            row['candidate'] = candidate(binary, data, config, index)
            log.write(json.dumps(row) + '\n')
            log.flush()
            rows.append(row)
    require(audit(binary.parent) == stock and
            all(sha((ROOT / k).read_bytes()) == v for k, v in inputs.items()), 'capture inputs changed')
    record = dict(schema=1, source_commit=commit, sources=inputs, build=stock, rows=rows,
                  driver_sha256=sha(runner[1].read_bytes()),
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__))
    wire = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(wire, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('private', 'binary', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    capture(args.private.resolve(), args.binary.resolve(), args.output.resolve())
