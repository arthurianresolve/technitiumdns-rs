"""Run Q027 signature expiration with the peer unavailable and then recovered."""

import argparse
from dataclasses import replace
import gzip
import json
from pathlib import Path
import subprocess
import time

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.name
import dns.rrset
from dns.rdatatype import DNSKEY, DS

from capture_denial_bounds import proof_sets
from capture_denial_corpus import exchange, records
from compare_policy_lists import require
from denial_bound_cases import APEX
from denial_corpus_cases import ROOT, sha
from denial_corpus_fixture import Fixture, projection, rr
from native_stock_build import audit
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, target
from runtime_source import capture_runtime_source, same_runtime_source
from signed_stale_ttl_cases import ADDRESS, PHASES, SOURCES, schedule


def signed_data(profile, now):
    zones = [dns.name.from_text(name) for name in ('.', 'example.', APEX)]
    keys = {zone: Ed25519PrivateKey.generate() for zone in zones}
    sets = {z: dns.rrset.from_rdata(z, 60, dns.dnssec.make_dnskey(k.public_key(), 'ED25519'))
            for z, k in keys.items()}
    checks = []

    def sign(zone, data, lifetime=3600):
        sig = dns.dnssec.sign(data, keys[zone], zone, sets[zone][0],
                               inception=now - 60, expiration=now + lifetime)
        signed = dns.rrset.from_rdata(data.name, data.ttl, sig)
        dns.dnssec.validate(data, signed, sets, now=now)
        dns.dnssec.validate(data, signed, sets, now=now + lifetime)
        try:
            dns.dnssec.validate(data, signed, sets, now=now + lifetime + 1)
        except dns.dnssec.ValidationFailure:
            pass
        else:
            raise ValueError('expired fixture signature validated')
        checks.append(dict(owner=str(data.name), signer=str(zone), kind=dns.rdatatype.to_text(data.rdtype),
                           verdict='valid', inception=sig.inception, expiration=sig.expiration,
                           original_ttl=sig.original_ttl, signature_sha256=sha(sig.to_digestable())))
        return [data, signed]

    chain = {(z, DNSKEY): sign(z, sets[z]) for z in zones}
    for child in zones[1:]:
        data = dns.rrset.from_rdata(child, 60, dns.dnssec.make_ds(child, sets[child][0], 'SHA256'))
        chain[child, DS] = sign(child.parent(), data)
    base = Fixture(sets[dns.name.root][0].key, chain, [], [], now, checks, None)
    kind = profile['kind']
    query = profile['question']
    if kind in ADDRESS:
        data = rr(query['name'], kind, ADDRESS[kind][0])
        data.ttl = 1
        prime = replace(base, answers=sign(zones[-1], data, 4))
    else:
        soa = rr(APEX, 'SOA', f'ns.{APEX} hostmaster.{APEX} 1 60 60 600 60')
        proof, = proof_sets(dict(kind=kind, bound='window'))
        prime = replace(base, authority=sign(zones[-1], soa) + sign(zones[-1], proof, 4))
    fresh = rr(query['name'], query['kind'], ADDRESS[query['kind']][1])
    fresh.ttl = 20
    return prime, base, replace(base, answers=sign(zones[-1], fresh))


def trial(binary, profile, index):
    # Aim early within each second, leaving room for daemon startup and the wire exchanges.
    time.sleep(1.02 - time.time() % 1)
    now = int(time.time())
    prime, empty, fresh = signed_data(profile, now)
    replies, processes = [], []
    with channel('127.0.0.12') as peer:
        route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(prime.anchor))
        views = [dict(clients='127.0.0.1/32', default=route)]
        with daemon(None, views=views, binary=binary, processes=processes, **profile['limits']) as (client, _):
            proc, = processes
            require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong daemon')
            for offset, (phase, second) in enumerate(PHASES):
                time.sleep(max(0, now + second + (0.4 if second == 5 else 0.1) - time.time()))
                fixture = prime if second == 0 else fresh if second == 5 else empty
                code = 'SERVFAIL' if fixture is empty else 'NXDOMAIN' if fixture.authority else 'NOERROR'
                before = time.time_ns()
                reply = exchange(client, peer, dict(input_rcode=code, case_suffix='stale-ttl'), fixture,
                                 phase, profile['question'], 48000 + index * 10 + offset)
                after = time.time_ns()
                require(before // 10**9 == after // 10**9 == now + second, 'signature boundary missed')
                replies.append(dict(reply, before_ns=before, after_ns=after))
    chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
             for (name, kind), pair in prime.chain.items()}
    section = prime.answers or prime.authority
    return dict(profile=profile, pid=proc.pid, exit_code=proc.returncode, generated=now, anchor=sha(prime.anchor),
                chain=chain, signatures=prime.signature_checks, supplied=records(section), data=projection(section),
                replacement=records(fresh.answers), fresh=projection(fresh.answers), replies=replies)


def capture(binary, output):
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    build = audit(binary.parent)
    require(same_runtime_source(ROOT, build['source_commit'], commit) and
            build['binary_sha256'] == sha(binary.read_bytes()), 'signed stale TTL daemon differs')
    inputs = {path: sha(subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT))
              for path in SOURCES}
    require(all(sha((ROOT / path).read_bytes()) == digest for path, digest in inputs.items()),
            'capture source differs from committed harness')
    profiles = list(schedule())
    rows = []
    output.mkdir(parents=True, exist_ok=False)
    with (output / 'trials.jsonl').open('x') as log:
        for profile in profiles + profiles[::-1]:
            row = trial(binary, profile, len(rows))
            log.write(json.dumps(row) + '\n')
            log.flush()
            rows.append(row)
    require(audit(binary.parent) == build and
            all(sha((ROOT / path).read_bytes()) == digest for path, digest in inputs.items()),
            'capture build or source changed')
    record = dict(schema=1, source_commit=commit, sources=inputs, build=build, rows=rows,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__))
    data = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    (output / 'signed.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output.resolve())
