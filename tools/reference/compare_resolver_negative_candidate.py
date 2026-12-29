#!/usr/bin/env python3
"""Normalize two independent Rust signed-negative daemon observations."""

import copy
from collections import Counter
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from check_resolver_negative_proof_reference import main as check_ordinary_reference
from compare_resolver_negative_semantic import validate_reference as validate_semantic_reference
from compare_resolver_validation import same_record
from runtime_source import validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / 'evidence/s05'
LEGACY_SOURCES = (
    'Cargo.toml',
    'Cargo.lock',
    'tools/resolver-spike/Cargo.toml',
    'tools/reference/capture_daemon_negative_proof.sh',
    'tools/reference/compare_resolver_negative_candidate.py',
    'tools/reference/compare_resolver_negative_semantic.py',
    'tools/reference/compare_resolver_validation.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/replay_daemon_negative_proof.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/check_resolver_negative_proof_reference.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py',
    'tools/resolver-spike/src/validation_trials/reference_peer.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-wire/src/datagram.rs',
    'crates/tdns-wire/src/datagram/policy.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
)
SOURCES = LEGACY_SOURCES + (
    'tools/reference/runtime_source.py',
    'vendor/hickory-net/src/dnssec/mod.rs',
    'vendor/hickory-net/src/dnssec/handle_tests.rs',
)
LEGACY_CONTROLS = (
    'ordinary reply changed',
    'semantic checked verdict changed',
    'semantic CD diagnostic changed',
    'peer sequence changed',
    'peer DNSSEC flags changed',
    'source digest changed',
    'source commit changed',
    'process identity reused',
)
CONTROLS = LEGACY_CONTROLS + ('duplicate response DNSKEY fetch', 'missing trust-chain DNSKEY fetch')
LEGACY_PROFILE = 'pre-response-dnskey-reuse'
REUSE_PROFILE = 'response-local-authenticated-dnskey-reuse-v1'
DNSKEY_REUSE_COMMIT = '881e73b1e73a1f95d4bf2942db832c7f832ccaf2'
SEMANTIC_DIAGNOSTIC = 'Attack detected! lab.example.com NSEC IN'
REPLY_FIELDS = frozenset({
    'id', 'rcode', 'ad', 'cd', 'answers', 'authority', 'signatures', 'nsec', 'ede',
})
PEER_FIELDS = frozenset({'listener', 'cd', 'ecs', 'do', 'name', 'rd', 'source', 'type'})


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs_and_references():
    with redirect_stdout(StringIO()):
        check_ordinary_reference()
    ordinary_input = EVIDENCE / 'resolver-negative-proof-inputs.json'
    ordinary_reference = EVIDENCE / 'resolver-negative-proof-reference.json'
    semantic_input = EVIDENCE / 'resolver-negative-semantic-inputs.json'
    semantic_reference = EVIDENCE / 'resolver-negative-semantic-reference.json'
    ordinary = json.loads(ordinary_input.read_bytes())
    original = json.loads(ordinary_reference.read_bytes())
    semantic = json.loads(semantic_input.read_bytes())
    semantic_original = json.loads(semantic_reference.read_bytes())
    require(original['input_sha256'] == sha(ordinary_input)
            and semantic_original['input_sha256'] == sha(semantic_input),
            'signed-negative original input provenance differs')
    validate_semantic_reference(semantic, semantic_original)
    return ordinary, original, semantic, semantic_original


def validate_provenance(build, *, binaries=None, require_current=True):
    source_names = set(build['source_sha256'])
    prior_sources = set(LEGACY_SOURCES) - {'crates/tdns-resolver/src/backend/udp.rs'}
    require((source_names == set(SOURCES) if require_current
             else source_names in (prior_sources, set(LEGACY_SOURCES), set(SOURCES)))
            and (not require_current
                 or all(build['source_sha256'][name] == sha(ROOT / name) for name in SOURCES)),
            'signed-negative candidate source digest differs')
    require(build['ordinary_input_sha256'] == sha(EVIDENCE / 'resolver-negative-proof-inputs.json')
            and build['ordinary_reference_sha256'] == sha(EVIDENCE / 'resolver-negative-proof-reference.json')
            and build['semantic_input_sha256'] == sha(EVIDENCE / 'resolver-negative-semantic-inputs.json')
            and build['semantic_reference_sha256'] == sha(EVIDENCE / 'resolver-negative-semantic-reference.json')
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['source_commit']) == 40
            and bytes.fromhex(build['source_commit']),
            'signed-negative candidate input or toolchain provenance differs')
    commit = build['source_commit']
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'signed-negative candidate source commit is not an ancestor')
    if peer_work_profile(commit) == REUSE_PROFILE:
        require(build.get('runtime_source') is not None,
                'signed-negative current profile requires a full runtime source snapshot')
    validate_runtime_source(build.get('runtime_source'), ROOT, commit, require_current=require_current)
    locked = subprocess.run(['git', 'show', f'{commit}:Cargo.lock'], cwd=ROOT,
                            check=False, capture_output=True)
    require(locked.returncode == 0
            and hashlib.sha256(locked.stdout).hexdigest() == build['cargo_lock_sha256'],
            'signed-negative candidate lockfile differs from its source commit')
    for name in build['source_sha256']:
        recorded = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                                  check=False, capture_output=True)
        require(recorded.returncode == 0
                and hashlib.sha256(recorded.stdout).hexdigest()
                == build['source_sha256'][name],
                f'signed-negative candidate source was not committed: {name}')
    for key in ('daemon_sha256', 'peer_sha256'):
        require(len(build[key]) == 64 and bytes.fromhex(build[key]),
                f'signed-negative candidate {key} missing')
    if binaries is not None:
        daemon, peer = binaries
        require(build['daemon_sha256'] == sha(daemon)
                and build['peer_sha256'] == sha(peer),
                'signed-negative candidate executable digest differs')


def peer_work_profile(commit):
    """Select the source-era contract; captured counts cannot select their own oracle."""
    result = subprocess.run(['git', 'merge-base', '--is-ancestor', DNSKEY_REUSE_COMMIT, commit],
                            cwd=ROOT, check=False, capture_output=True)
    require(result.returncode in (0, 1), 'signed-negative DNSKEY reuse source era is unavailable')
    return REUSE_PROFILE if result.returncode == 0 else LEGACY_PROFILE


def expected_peer_queries(name, scenario, profile):
    """The fixture has four authenticated key owners and three delegation edges.

    SOA and NSEC share one live child DNSKEY response after 881e73b1. The
    historical profile fetched it twice. Failed denial authentication also
    performs the fixture's parent-DS and minimized-NS fallback work.
    """
    require(profile in (LEGACY_PROFILE, REUSE_PROFILE), 'signed-negative peer-work profile differs')
    expected = Counter({(name + '.', 1): 1})
    for zone in ('.', 'com.', 'example.com.', 'lab.example.com.'):
        expected[zone, 48] = 2 if zone == 'lab.example.com.' and profile == LEGACY_PROFILE else 1
    for zone in ('com.', 'example.com.', 'lab.example.com.'):
        expected[zone, 43] = 1
    if scenario in ('bad_denial', 'bad_nxdomain'):
        expected['lab.example.com.', 43] += 1
        expected[name + '.', 2] += 1
    if scenario == 'bad_nxdomain':
        expected['lab.example.com.', 2] += 1
    return expected


def validate_peer(peer, name, scenario, profile):
    # Work remains a candidate contract. Original work is reported separately.
    names = {
        '.': {48},
        'com.': {43, 48},
        'example.com.': {43, 48},
        'lab.example.com.': {2, 43, 48},
    }
    names[name + '.'] = names.get(name + '.', set()) | {1, 2}
    expected = expected_peer_queries(name, scenario, profile)
    require(type(peer) is list and len(peer) == expected.total()
            and all(type(row) is dict and set(row) == PEER_FIELDS
                    and type(row['name']) is str and type(row['type']) is int for row in peer),
            'signed-negative candidate peer row shape differs')
    require(all(row['listener'] == '127.0.0.12:8854'
                    and row['source'] == '127.0.0.22'
                    and row['rd'] is True and row['cd'] is True
                    and row['do'] is True and row['ecs'] is False for row in peer),
            'signed-negative candidate peer DNSSEC flags, ECS or listener differ')
    require(peer[0]['name'] == name + '.' and peer[0]['type'] == 1
            and all(row['type'] in names.get(row['name'], set()) for row in peer)
            and sum(row['name'] == name + '.' and row['type'] == 1 for row in peer) == 1,
            'signed-negative candidate peer sequence shape differs')
    require(Counter((row['name'], row['type']) for row in peer) == expected,
            'signed-negative candidate peer trust-chain work differs')


def validate(raw, ordinary, original, semantic, semantic_original, *, profile):
    require(raw['case'] == 'S05-VALIDATION-002'
            and len(raw['ordinary']) == len(ordinary['trials']) == 4
            and len(raw['semantic']) == len(semantic['trials']) == 2,
            'signed-negative candidate trial identity differs')
    for trial, spec, baseline in zip(
            raw['ordinary'], ordinary['trials'], original['trials'], strict=True):
        name = spec.get('name', ordinary['name'])
        require(trial['scenario'] == spec['scenario'] == baseline['scenario']
                and trial['name'] == name == baseline['name']
                and len(trial['replies']) == len(ordinary['queries']) == 4,
                'signed-negative candidate ordinary trial differs')
        for reply, query, expected in zip(trial['replies'], ordinary['queries'],
                                          baseline['replies'], strict=True):
            actual = {key: value for key, value in reply.items() if key != 'phase'}
            baseline_fields = {key: expected[key] for key in REPLY_FIELDS}
            require(set(reply) == REPLY_FIELDS | {'phase'}
                    and reply['phase'] == query['phase']
                    and same_record(actual, baseline_fields),
                    'signed-negative candidate ordinary reply differs')
        validate_peer(trial['peer'], name, trial['scenario'], profile)
    for trial, spec, baseline in zip(
            raw['semantic'], semantic['trials'], semantic_original['trials'], strict=True):
        name = spec.get('name', semantic['name'])
        require(trial['scenario'] == spec['scenario'] == baseline['scenario']
                and trial['name'] == name == baseline['name']
                and len(trial['replies']) == len(semantic['queries']) == 4,
                'signed-negative candidate semantic trial differs')
        for index, (reply, query) in enumerate(zip(trial['replies'], semantic['queries'], strict=True)):
            require(set(reply) == REPLY_FIELDS | {'phase'}
                    and reply['id'] == semantic['first_id'] + index
                    and reply['phase'] == query['phase']
                    and reply['cd'] is query['cd']
                    and reply['ad'] is False
                    and reply['answers'] == [],
                    'signed-negative candidate semantic reply identity differs')
            if query['cd']:
                require(reply['rcode'] == baseline['replies'][index]['rcode']
                        and same_record(reply['authority'], baseline['replies'][index]['authority'])
                        and same_record(reply['signatures'], baseline['replies'][index]['signatures'])
                        and reply['nsec'] == baseline['replies'][index]['nsec']
                        and reply['ede'] == [{'code': 6, 'text': SEMANTIC_DIAGNOSTIC}],
                        'signed-negative candidate semantic CD diagnostic differs')
            else:
                require(reply['rcode'] == 2
                        and reply['authority'] == []
                        and reply['signatures'] == []
                        and reply['nsec'] == []
                        and reply['ede'] == [{'code': 12, 'text': SEMANTIC_DIAGNOSTIC}],
                        'signed-negative candidate semantic checked verdict differs')
        validate_peer(trial['peer'], name, trial['scenario'], profile)
    return {'ordinary': raw['ordinary'], 'semantic': raw['semantic']}


def compare(left, right, build, binaries=None):
    ordinary, original, semantic, semantic_original = inputs_and_references()
    validate_provenance(build, binaries=binaries)
    profile = peer_work_profile(build['source_commit'])
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'signed-negative candidate process identity reused')
    first = validate(left, ordinary, original, semantic, semantic_original, profile=profile)
    second = validate(right, ordinary, original, semantic, semantic_original, profile=profile)
    require(same_record(first, second),
            'signed-negative candidate independent peer sequence or reply differs')
    peer_work = [
        {'scenario': candidate['scenario'],
         'original': len(baseline['peer']),
         'candidate': len(candidate['peer'])}
        for candidates, baselines in ((first['ordinary'], original['trials']),
                                      (first['semantic'], semantic_original['trials']))
        for candidate, baseline in zip(candidates, baselines, strict=True)
    ]
    return {'case': 'S05-VALIDATION-002', 'provenance': build,
            'peer_work_profile': profile,
            'process_ids': [left['process'], right['process']],
            'trials': first, 'peer_work': peer_work,
            'controls_rejected': list(CONTROLS if profile == REUSE_PROFILE else LEGACY_CONTROLS)}


def negative_controls(left, right, build, binaries):
    def rejected(label, reason, changed_left, changed_right, changed_build):
        try:
            compare(changed_left, changed_right, changed_build, binaries)
        except ValueError as error:
            require(reason in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'signed-negative candidate control accepted: {label}')

    changed = copy.deepcopy(right)
    changed['ordinary'][0]['replies'][0]['ad'] = False
    rejected(CONTROLS[0], 'ordinary reply differs', left, changed, build)
    changed = copy.deepcopy(right)
    changed['semantic'][0]['replies'][0]['rcode'] = 0
    rejected(CONTROLS[1], 'semantic checked verdict differs', left, changed, build)
    changed = copy.deepcopy(right)
    changed['semantic'][0]['replies'][2]['ede'][0]['code'] = 12
    rejected(CONTROLS[2], 'semantic CD diagnostic differs', left, changed, build)
    changed = copy.deepcopy(right)
    changed['ordinary'][0]['peer'][1], changed['ordinary'][0]['peer'][2] = (
        changed['ordinary'][0]['peer'][2], changed['ordinary'][0]['peer'][1])
    rejected(CONTROLS[3], 'independent peer sequence or reply differs', left, changed, build)
    changed = copy.deepcopy(right)
    changed['ordinary'][0]['peer'][0]['do'] = False
    rejected(CONTROLS[4], 'peer DNSSEC flags, ECS or listener differ', left, changed, build)
    changed_build = copy.deepcopy(build)
    changed_build['source_sha256'][SOURCES[0]] = '0' * 64
    rejected(CONTROLS[5], 'source digest differs', left, right, changed_build)
    changed_build = copy.deepcopy(build)
    changed_build['source_commit'] = '0' * 40
    rejected(CONTROLS[6], 'source commit is not an ancestor', left, right, changed_build)
    changed = copy.deepcopy(right)
    changed['process'] = left['process']
    rejected(CONTROLS[7], 'process identity reused', left, changed, build)
    if peer_work_profile(build['source_commit']) == REUSE_PROFILE:
        changed = copy.deepcopy(right)
        changed['ordinary'][0]['peer'].append(copy.deepcopy(changed['ordinary'][0]['peer'][1]))
        rejected(CONTROLS[8], 'peer row shape differs', left, changed, build)
        changed = copy.deepcopy(right)
        rows = changed['ordinary'][0]['peer']
        root_key = next(row for row in rows if row['name'] == '.' and row['type'] == 48)
        root_key['name'], root_key['type'] = 'com.', 43
        rejected(CONTROLS[9], 'peer trust-chain work differs', left, changed, build)


def validate_report(report, *, require_current=True):
    ordinary, original, semantic, semantic_original = inputs_and_references()
    validate_provenance(report['provenance'], require_current=require_current)
    profile = peer_work_profile(report['provenance']['source_commit'])
    require(report.get('peer_work_profile', LEGACY_PROFILE) == profile,
            'signed-negative report peer-work profile differs from its source era')
    require(report['case'] == 'S05-VALIDATION-002'
            and len(report['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and report['process_ids'][0] != report['process_ids'][1]
            and report['controls_rejected'] == list(
                CONTROLS if profile == REUSE_PROFILE else LEGACY_CONTROLS),
            'signed-negative candidate report identity differs')
    normalized = validate({'case': report['case'], **report['trials']},
                          ordinary, original, semantic, semantic_original, profile=profile)
    expected_work = [
        {'scenario': candidate['scenario'],
         'original': len(baseline['peer']),
         'candidate': len(candidate['peer'])}
        for candidates, baselines in ((normalized['ordinary'], original['trials']),
                                      (normalized['semantic'], semantic_original['trials']))
        for candidate, baseline in zip(candidates, baselines, strict=True)
    ]
    require(report['peer_work'] == expected_work,
            'signed-negative candidate peer-work summary differs')


if __name__ == '__main__':
    require(len(sys.argv) == 4,
            'usage: compare_resolver_negative_candidate.py RUN DAEMON PEER')
    run = Path(sys.argv[1])
    left = json.loads((run / 'a.json').read_bytes())
    right = json.loads((run / 'b.json').read_bytes())
    build = json.loads((run / 'provenance.json').read_bytes())
    binaries = (Path(sys.argv[2]), Path(sys.argv[3]))
    result = compare(left, right, build, binaries)
    negative_controls(left, right, build, binaries)
    output = run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)
