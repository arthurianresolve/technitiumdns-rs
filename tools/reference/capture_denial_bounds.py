"""Capture per-bound ordinary signed denials and complete NSEC3 parameter sets."""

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
from dns.rdatatype import DNSKEY, DS, NS

from capture_denial_corpus import exchange, records
from capture_validation_lifetimes import daemon, snapshot
from compare_policy_lists import require
from denial_bound_cases import APEX, QUESTION, SALTS, schedule, sources
from denial_corpus_cases import ROOT, sha
from native_stock_build import audit
from denial_corpus_fixture import Fixture, nsec, projection, rr
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel
from runtime_source import capture_runtime_source


def proof_sets(profile):
    if profile['kind'] == 'NSEC':
        return [nsec(APEX, APEX, 'NS SOA DNSKEY')]
    result = []
    order = profile['value'] if profile['bound'] == 'chains' else 'plain'
    for label in order.split('+'):
        salt = SALTS[label]
        hashes = [dns.dnssec.nsec3_hash(name, None if salt == '-' else salt, 0, 1)
                  for name in (APEX, QUESTION['name'], '*.' + APEX)]
        require(len(set(hashes)) == 3, 'apex, next closer and wildcard must be distinct')
        owner = hashes[0]
        result.append(rr(owner + '.' + APEX, 'NSEC3',
                         f'1 0 0 {salt} {owner} NS SOA RRSIG DNSKEY NSEC3PARAM'))
    return result


def fixture_for(profile, *, prepare_expiration=False):
    if profile['value'] in ('inception', 'expiration'):
        # Leave most of a full wall-clock second for both client reads.
        time.sleep(1.02 - time.time() % 1)
    now = int(time.time())
    if prepare_expiration and profile['value'] == 'expiration':
        # Start the reference host before the measured second begins.
        now += 1
    zones = [dns.name.from_text(name) for name in ('.', 'example.', APEX)]
    keys = {zone: Ed25519PrivateKey.generate() for zone in zones}
    sets = {z: dns.rrset.from_rdata(z, 60, dns.dnssec.make_dnskey(k.public_key(), 'ED25519'))
            for z, k in keys.items()}
    checks = []

    def limit(which, default=60):
        return profile['value'] if profile['bound'] == which else default

    def sign(signer, data, component=None):
        proof = component == 'proof'
        window = limit('window', 'valid') if proof else 'valid'
        verdict = window if window in ('expired', 'future') else 'valid'
        start, end = {'valid': (-60, 3600), 'expired': (-7200, -3600), 'future': (3600, 7200),
                      'inception': (0, 3600), 'expiration': (-60, 0)}[window]
        if proof:
            data.ttl = limit('original')
        sig = dns.dnssec.sign(data, keys[signer], signer, sets[signer][0],
                               inception=now + start, expiration=now + end)
        signature = dns.rrset.from_rdata(data.name, 60, sig)
        if component:
            data.ttl = limit(component)
            signature.ttl = limit('signature' if proof else 'soa_signature')
        dns.dnssec.validate(data, signature, sets, now=now + start + 30)
        try:
            dns.dnssec.validate(data, signature, sets, now=now)
        except dns.dnssec.ValidationFailure:
            require(verdict != 'valid', 'current signature failed')
        else:
            require(verdict == 'valid', 'signature outside its window passed')
        checks.append(dict(owner=str(data.name), signer=str(signer), kind=dns.rdatatype.to_text(data.rdtype),
                           verdict=verdict, signature_sha256=sha(sig.to_digestable()),
                           inception=sig.inception, expiration=sig.expiration, original_ttl=sig.original_ttl))
        return [data, signature]

    chain = {(z, DNSKEY): sign(z, sets[z]) for z in zones}
    for child in zones[1:]:
        data = dns.rrset.from_rdata(child, 60, dns.dnssec.make_ds(child, sets[child][0], 'SHA256'))
        chain[child, DS] = sign(child.parent(), data)
    soa = rr(APEX, 'SOA', f"ns.{APEX} hostmaster.{APEX} 1 60 60 600 {limit('minimum')}")
    authority = sign(zones[-1], soa, 'soa')
    for proof in proof_sets(profile):
        authority.extend(sign(zones[-1], proof, 'proof'))
    return Fixture(sets[dns.name.root][0].key, chain, [], authority, now, checks, None)


def trial(binary, profile, index, fixture):
    # No alternative authority is available for failed signature validation.
    fallback = {(dns.name.from_text(n), NS): [] for n in (QUESTION['name'], APEX, 'example.', '.')}
    served = replace(fixture, chain=fixture.chain | fallback)
    replies = []
    with channel('127.0.0.12') as peer, daemon(binary, peer, fixture, 0) as (client, proc):
        require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong daemon')
        start = Path(f'/proc/{proc.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        initial = snapshot(proc)
        started = time.monotonic_ns()
        phases = ['cold', 'repeat']
        if profile['value'] == 3:
            phases.extend(['aged', 'expired'])
        for offset, phase in enumerate(phases):
            if phase in ('aged', 'expired'):
                time.sleep(1.1 if phase == 'aged' else 2.1)
            elapsed = time.monotonic_ns() - started
            before = time.time_ns()
            reply = exchange(client, peer, dict(input_rcode='NXDOMAIN', case_suffix='bounds'), served,
                             phase, QUESTION, 47000 + 4 * index + offset)
            after = time.time_ns()
            if profile['value'] in ('inception', 'expiration'):
                require(before // 10**9 == after // 10**9 == fixture.generated,
                        'client exchange straddled the signature boundary')
            replies.append(reply | dict(offset_ns=elapsed, before_ns=before, after_ns=after, snapshot=snapshot(proc)))
    chain = {f'{name}/{dns.rdatatype.to_text(kind)}': records(pair)
             for (name, kind), pair in fixture.chain.items()}
    return dict(profile=profile, process=sha(f'{proc.pid}:{start}'.encode()), exit_code=proc.returncode,
                initial=initial, anchor=sha(fixture.anchor), generated=fixture.generated, chain=chain,
                signatures=fixture.signature_checks, authority=projection(fixture.authority),
                supplied=records(fixture.authority), replies=replies)


def fixtures(profiles, *, prepare_expiration=False):
    # Use the same signed components alone and in each order. Every trial
    # still starts a fresh process, and the second pass gets a new root.
    combined = fixture_for(next(p for p in profiles if p['value'] == 'plain+salted'))
    plain, salted = combined.authority[2:4], combined.authority[4:]
    for profile in profiles:
        if profile['bound'] != 'chains':
            yield fixture_for(profile, prepare_expiration=prepare_expiration)
            continue
        authority = combined.authority[:2]
        for label in profile['value'].split('+'):
            authority.extend(plain if label == 'plain' else salted)
        active = {str(r.name) for r in authority}
        checks = [c for c in combined.signature_checks if c['kind'] != 'NSEC3' or c['owner'] in active]
        yield replace(combined, authority=authority, signature_checks=checks)


def capture(binary, output):
    require_isolated_namespace()
    build = audit(binary.parent)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(build['binary_sha256'] == sha(binary.read_bytes()) and
            build['runtime_source'] == capture_runtime_source(ROOT, commit), 'daemon build differs')
    inputs = sources()
    require(all(sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) == digest
                for p, digest in inputs.items()), 'capture sources differ from the committed harness')
    profiles = list(schedule())
    rows = []
    output.mkdir(parents=True, exist_ok=False)
    with (output / 'trials.jsonl').open('x') as log:
        for order in (profiles, profiles[::-1]):
            for profile, fixture in zip(order, fixtures(order), strict=True):
                row = trial(binary, profile, len(rows), fixture)
                log.write(json.dumps(row) + '\n')
                log.flush()
                rows.append(row)
    require(inputs == sources() and sha(binary.read_bytes()) == build['binary_sha256'],
            'capture source or binary changed during replay')
    report = dict(schema=1, source_commit=commit, sources=inputs, build=build, rows=rows,
                  versions=dict(dnspython=dns.__version__, cryptography=cryptography.__version__))
    data = json.dumps(report, separators=(',', ':'), sort_keys=True).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output)
