"""Verify source-bound positive algorithm observations without cryptography dependencies."""

from collections import Counter
import hashlib
import json
import re
import struct
import subprocess

from committed_sources import source_digests
from pinned_pq_positive_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from reviewed_evidence import verify_group
from paired_rust_reports import candidates
from verify_signed_zero_denial import digest, historical
from verify_zero_coexistence import validate_build


FOLDER = ROOT / 'evidence/s05/pinned-pq-positive'
GROUP_SHA = 'efc63b2d3b42b116aa9addc2b556aec5c1f1fc9c9873d395f63fb5e6a80f8388'
UNSUPPORTED = {'dnssec_algorithm_18', 'dnssec_algorithm_19', 'dnssec_dual_pq_only_valid'}
ALGORITHMS = {'signed': [15], 'dnssec_algorithm_14': [14], 'dnssec_algorithm_18': [18],
              'dnssec_algorithm_19': [19], 'dnssec_dual_valid': [15, 18], 'dnssec_dual_pq_only_valid': [15, 18]}


def query_wire(name, ident, do=True, cd=False):
    owner = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.rstrip('.').split('.')) + b'\0'
    return (struct.pack('!6H', ident, 0x100 | (0x10 if cd else 0), 1, 0, 0, 1) + owner + struct.pack('!2H', 1, 1) +
            b'\0' + struct.pack('!HHIH', 41, 1232, 0x8000 if do else 0, 0))


def expected_work(scenario, role):
    small = scenario in ('signed', 'dnssec_algorithm_14')
    child_key = role != 'original' or scenario not in UNSUPPORTED
    result = Counter({('lab.example.com.', 'A', 'udp', not small): 1})
    if not small:
        result['lab.example.com.', 'A', 'tcp', False] += 1
    for owner in ('.', 'com.', 'example.com.'):
        result[owner, 'DNSKEY', 'udp', False] += 1
    for owner in ('com.', 'example.com.', 'lab.example.com.'):
        result[owner, 'DS', 'udp', False] += 1
    if child_key:
        result['lab.example.com.', 'DNSKEY', 'udp', not small] += 1
        if not small:
            result['lab.example.com.', 'DNSKEY', 'tcp', False] += 1
    return result


def validate_replies(row, role):
    spec, original = load_spec(), role == 'original'
    scenario = row['scenario']
    count = sum(expected_work(scenario, role).values())
    require(len(row['replies']) == 3, 'positive algorithm client phase missing')
    for index, (reply, step) in enumerate(zip(row['replies'], spec['queries'], strict=True)):
        ad = scenario not in UNSUPPORTED if original else True
        if original and scenario == 'dnssec_dual_valid' and index == 0:
            ad = False
        ede = []
        if index == 0:
            ede.append(dict(code=0, text=''))
            if original and scenario in UNSUPPORTED:
                ede.append(dict(code=1, text='lab.example.com'))
        expected = dict(id=spec['first_id'] + index, phase=step['phase'], rcode=0, ad=ad, cd=step['cd'], dnssec_ok=True,
                        truncated=False, answers=[1, 46], addresses=['192.0.2.1'],
                        signatures=[dict(type_covered=1, algorithm=algorithm) for algorithm in ALGORITHMS[scenario]],
                        ede=ede, peer_queries=count,
                        query_sha256=hashlib.sha256(query_wire(spec['name'], spec['first_id'] + index, cd=step['cd'])).hexdigest())
        require({key: value for key, value in reply.items() if key not in ('reply_sha256', 'bytes')} == expected and
                digest(reply['reply_sha256']) and type(reply['bytes']) is int and 100 <= reply['bytes'] <= 65535,
                'positive algorithm answer, AD/CD/DO, diagnostic, input or peer count differs')


def validate_row(row, role, assemblies):
    require(type(row['process']) is int and row['process'] > 0 and type(row['peer_process']) is int and
            row['peer_process'] > 0 and row['peer_process'] != row['process'] and
            re.fullmatch(r'net:\[\d+\]', row['namespace']) and re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
            row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
            digest(row['root_key_sha256']) and digest(row['raw_capture_sha256']), 'positive process, namespace or artifact identity differs')
    expected_algorithms = sorted({15, *ALGORITHMS[row['scenario']]})
    require(row['fixture_verified'] == dict(algorithms=expected_algorithms,
            verified_signatures=10 if row['scenario'].startswith('dnssec_dual_') else 8,
            root_matches=True, ds_matches=True, verifier='dnspython + cryptography ML-DSA-44 + MTL-LDNS') and
            row['ldns_version'] == '1.9.2', 'positive independent fixture verification missing or changed')
    control = row['authority']
    require({key: value for key, value in control.items() if key not in ('query_sha256', 'reply_sha256')} == dict(
        name=load_spec()['control_name'], address='192.0.2.77', aa=True, ad=False, ttl=60, peer_queries=0) and
        digest(control['reply_sha256']) and control['query_sha256'] == hashlib.sha256(query_wire(load_spec()['control_name'], 29999, do=False)).hexdigest(),
        'positive same-process authority control differs')
    require(Counter((q['name'], q['type'], q['transport'], q['truncated']) for q in row['queries']) == expected_work(row['scenario'], role),
            'positive UDP/TCP fallback, chain queries or unsupported-key omission differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is query['cd'] is query['do'] is True and
                digest(query['query_sha256']) and digest(query['reply_sha256']) and type(query['bytes']) is int and query['bytes'] > 0,
                'positive relay identity, flags or observed wire binding differs')
    validate_replies(row, role)
    if role == 'original':
        identity = row['original_identity']
        require(identity['process'] == row['process'] and identity['scenario'] == row['scenario'] and identity['validation'] is True and
                identity['runtime'] == '10.0.16' and identity['framework'] == '.NET 10.0.16' and
                identity['culture'] == 'en-US' and identity['observation_ms'] == load_spec()['observation_ms'] and
                identity['assemblies'] == assemblies and row['snapshots'] == [] and len(row['retained']) == 3,
                'positive original loaded identity or direct observations differ')
        expected = Counter({'A': 1, 'DS': 1})
        if row['scenario'] not in UNSUPPORTED:
            expected['DNSKEY'] = 1
        if row['scenario'] == 'dnssec_dual_valid':
            expected['DNSKEY'] = expected['DS'] = 2
        for records in row['retained']:
            require(Counter(record['type'] for record in records) == expected, 'positive original retained key/DS state differs')
            for record in records:
                proof = 'Insecure' if row['scenario'] in UNSUPPORTED and record['type'] == 'A' else 'Secure'
                require(record['proof'] == proof and record['scope'] is None and record['expired'] is record['stale'] is False and
                        record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                        type(record['ttl']) is int and 0 < record['ttl'] <= record['original_ttl'] and
                        (record['address'] == '192.0.2.1' if record['type'] == 'A' else record['address'] is None),
                        'positive original proof class, scope, data or lifetime differs')
    else:
        require(row['original_identity'] is None and row['retained'] == [], 'positive native substituted original identity or cache state')
        if role == 'stock':
            require(row['snapshots'] == [], 'positive stock emitted observer state')
        else:
            validate_cache(row)


def validate_cache(row):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require([snapshot['event'] for snapshot in snapshots] == ['publish', 'warm', 'checked'],
            'positive publication, warm lookup or checked CD reuse missing')
    for index, snapshot in enumerate(snapshots):
        require(snapshot['pid'] == row['process'] and snapshot['route'] == snapshot['generation'] == 0 and
                snapshot['name'] == load_spec()['name'] and snapshot['ecs'] is snapshot['client_source'] is None and
                snapshot['unchecked'] is (index == 2) and snapshot['need_signatures'] is True and
                snapshot['entry_count'] == 1 and snapshot['scope_count'] == snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['request_in_flight'] is False, 'positive native lookup, cache or work accounting differs')
        entry, = snapshot['entries']
        require(entry['route'] == entry['generation'] == 0 and entry['name'] == load_spec()['name'] and
                entry['ecs'] is entry['client_source'] is entry['network'] is entry['scope_use'] is None and
                entry['answer_scope'] == 'None' and entry['ttl'] == 60 and
                entry['positive'] is entry['fresh'] is entry['eligible'] is entry['stale_allowed'] is entry['validating'] is
                entry['signatures_requested'] is entry['need_signatures'] is True and
                entry['negative_with_soa'] is entry['unchecked'] is entry['retry'] is False and
                entry['selected'] is (None if index == 0 else True), 'positive native retained proof, TTL or actual selection differs')
        require(snapshot['bytes'] == snapshots[0]['bytes'], 'positive warm or CD read changed cache reservation')


def validate(record, role, *, require_current=True):
    spec, commit = load_spec(), record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and record['schedule'] == spec['schedule'] and record['role'] == role,
            'positive capture identity differs')
    require(record['source_sha256'] == source_digests(ROOT, commit, source_paths(commit)) and
            record['source_sha256'][INPUT] == hashlib.sha256((ROOT / INPUT).read_bytes()).hexdigest(), 'positive captured source or frozen inputs differ')
    build = record['peer_build']
    for name, path in (('probe_tree', 'tools/resolver-spike'), ('crates_tree', 'crates'), ('vendor_tree', 'vendor')):
        require(build[name] == subprocess.check_output(['git', 'rev-parse', f'{commit}:{path}'], cwd=ROOT, text=True).strip(),
                'positive fixture peer source differs from the captured runtime')
    require(build['exit_code'] == 0 and build['features'] == ['validation'] and build['rustc'].startswith('rustc 1.99.1 ') and
            build['cargo'].startswith('cargo 1.99.1 ') and digest(build['binary_sha256']) and digest(build['build_log_sha256']) and
            build['cargo_lock_sha256'] == hashlib.sha256(historical(commit, 'tools/resolver-spike/Cargo.lock')).hexdigest(),
            'positive fixture peer locked build identity differs')
    require(record['tools'] == dict(python='3.13.5', dnspython='2.9.2', cryptography='51.0.1'), 'positive verification tool versions differ')
    assemblies = None
    if role == 'original':
        require(record['sdk'] == '10.0.405' and digest(record['runner_sha256']) and
                record['runner_overlay_sha256'] == hashlib.sha256(runner_source(historical(commit, 'tools/reference/ResolverValidation/Program.cs').decode()).encode()).hexdigest() and
                record['observer_sha256'] == hashlib.sha256(historical(commit, 'tools/reference/signed_zero_denial_original.cs')).hexdigest(),
                'positive original runner identity differs')
        assemblies = json.loads((ROOT / spec['parent_reference']).read_bytes())['provenance']['assemblies']
    else:
        validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
        validate_build(record, role, require_current=require_current)
    rows = record['results']
    require([(r['scenario'], r['repeat']) for r in rows] == list(profiles(spec)), 'positive scenario/repeat coverage differs')
    ids = {row['process'] for row in rows} | {row['peer_process'] for row in rows}
    require(len(ids) == len(rows) * 2 and len({row['root_key_sha256'] for row in rows}) == len(rows), 'positive process or fixture key reused')
    for row in rows:
        validate_row(row, role, assemblies)
    return ids


def compare_classical_parent(record):
    parent = json.loads((ROOT / load_spec()['parent_reference']).read_bytes())
    frozen, = [trial for trial in parent['trials'] if trial['scenario'] == 'signed' and trial['validation'] is True]
    count = 0
    for row in record['results']:
        if row['scenario'] != 'signed':
            continue
        for reply, original in zip(row['replies'], frozen['replies'], strict=True):
            require({key: reply[key] for key in original} == original, 'positive original common Ed25519 reply changed')
        peers = [dict(query, type={'A': 1, 'DNSKEY': 48, 'DS': 43}[query['type']]) for query in row['queries']]
        require([{key: query[key] for key in original} for query, original in zip(peers, frozen['peer'], strict=True)] == frozen['peer'],
                'positive original common Ed25519 peer work changed')
        count += len(row['replies'])
    return count


def comparison(records):
    differences = Counter()
    original, stock, observer = [records[role]['results'] for role in ('original', 'stock', 'observer')]
    for left, right, observed in zip(original, stock, observer, strict=True):
        for a, b, c in zip(left['replies'], right['replies'], observed['replies'], strict=True):
            for field in ('ad', 'ede', 'peer_queries', 'answers', 'signatures', 'dnssec_ok', 'cd'):
                differences[field] += int(a[field] != b[field])
            require({key: value for key, value in b.items() if key not in ('reply_sha256', 'bytes')} ==
                    {key: value for key, value in c.items() if key not in ('reply_sha256', 'bytes')},
                    'positive observer changed typed client fields or work counts')
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=12, compared_replies=36,
                original_parent_replies=compare_classical_parent(records['original']),
                differences={key: value for key, value in sorted(differences.items()) if value},
                original_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in original),
                rust_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in stock), approval='pending independent review')


def rust_reports(folder, *, require_current):
    return candidates(folder, {
        '608c18b5': '6534c4a05405bd4372bd7e148cb860be500a75a60905c8c11823a0da480e4a54',
        'd91aae8d': 'f8e94748099eaad87391017ce162b60d6371b9d378bc29a4d888e9bc7c268126',
        'a7330b6f': 'ccbaff62cfeea136807c55e01991f89649a68305f6f67246c508777c588a2785',
        '0ffdc971': '0f65d8cfd68b7bebb3f0eba2057923734f97b4146c509ec382f8bccaeb72629f',
        'bc8be5d9': '1e5a3e19a3c68ebb8d611c5a878cc7076db6a5a7448f369da65a71fee3e8289f',
        '6e772bdb': 'a585187a583d2403ed6a0b8ff13d344338bc44e67d07349c9fd3a9706390b7ad',
        '97b09ef5': '3de0ce07cffeec22d951ea9caf663ea6a762e99bda094d2166593c892663cd60',
        '83de0832': '9bd89ea8729fa8f463834cea64ed98ee86b22b95520fd1328b609b7aaa100b04',
        'b142287c': '4e2a7b0e350d1fa9e97938166874e610ec689119e7b80dec21a53c15f16ab33a',
        'ee75756b': '4f1e0b154886e28a7f64a46a2ad8461d3a4d864023005f0735686a9d3f6f7144',
    }, require_current=require_current)


def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', *[folder / f'{role}.json' for role in ('original', 'stock', 'observer')], folder / 'comparison.json']
    verify_group(ROOT, paths, GROUP_SHA, 'pinned positive DNSSEC algorithm comparison')
    rust = rust_reports(folder, require_current=require_current)
    records, ids = {}, set()
    for role in ('original', 'stock', 'observer'):
        record = json.loads((folder / 'original.json').read_bytes()) if role == 'original' else rust[role]
        found = validate(record, role, require_current=require_current)
        require(ids.isdisjoint(found), 'positive process reused across captures')
        ids.update(found)
        records[role] = record
    require(records['stock']['daemon_sha256'] != records['observer']['daemon_sha256'], 'positive observer substituted stock executable')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'positive algorithm comparison differs')
    return sum(len(record['results']) for record in records.values())


if __name__ == '__main__':
    print(verify(), 'pinned positive algorithm trials and independently verified fixture controls checked.')
