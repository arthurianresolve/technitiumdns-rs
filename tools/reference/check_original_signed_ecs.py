"""Validate the pinned signed ECS comparison without starting a DNS process."""

import hashlib
import ipaddress
import json
import re
import struct
import subprocess

from check_signed_ecs_overlap import (
    CHAIN, NAME, SOURCES, SUBNETS, TTL, answer, exact_steps, network, steps, zero_cap_steps,
)
from compare_policy_lists import require
from observe_bind_ecs_views import ROOT, git


REFERENCE = ROOT / 'evidence/s05/resolver-validation-ecs-reference.json'


def expected_rows(trial):
    family = trial['family']
    _, _, broad, narrow = SUBNETS[family]
    if trial['schedule'] == 'overlap':
        for phase, view, client, variant, scope in steps(family, trial['first']):
            prefix = ipaddress.ip_address(client).max_prefixlen
            cold = phase == 'cold'
            effective = variant if cold else 'broad'
            yield (phase, view, client, prefix, effective, scope if cold else broad,
                   narrow if cold else prefix, variant if cold else None)
        return
    for step in exact_steps(family):
        if step.phase == 'prime-covering' or step.phase == 'prefer-covering':
            variant, scope = 'shorter', broad - 1
        elif step.phase == 'reuse-exact':
            variant, scope = 'exact', broad
        else:
            variant, scope = step.variant, step.scope
        admitted = variant if step.phase in ('prime-exact', 'prime-shorter') else None
        yield (step.phase, step.view, step.client, step.source, variant, scope, step.source, admitted)


def verify_trial(trial, assemblies):
    family, schedule, transport = (trial[k] for k in ('family', 'schedule', 'transport'))
    lower, upper, broad, narrow = SUBNETS[family]
    scopes = dict(narrow=narrow, broad=broad, exact=broad, shorter=broad - 1)
    require(len(trial['identities']) == len(SOURCES), 'pinned scope process count differs')
    for identity in trial['identities']:
        require(type(identity['process']) is int and identity['process'] > 0
                and identity['validation'] is True and identity['assemblies'] == assemblies
                and identity['culture'] == 'en-US' and identity['scenario'] == schedule,
                'pinned scope process identity differs')

    if schedule == 'overlap':
        leaf_subnets = {network(host, narrow) for host in (lower, upper)}
    elif schedule == 'zero-cap':
        leaf_subnets = {network(lower, 0), None}
    else:
        leaf_subnets = {network(lower, prefix) for prefix in (broad, broad - 1)}
    require(all(row['source'] in SOURCES and row['transport'] == ('h2' if transport == 'doh' else 'dot')
                and row['rd'] is row['cd'] is row['do'] is True for row in trial['queries']),
            'pinned upstream source, encrypted transport or flags differ')
    for source in SOURCES:
        sent = [row for row in trial['queries'] if row['source'] == source]
        leaf = [row for row in sent if row['type'] == 'A']
        validation = [row for row in sent if row['type'] != 'A']
        require(len(leaf) == len(leaf_subnets) and all(row['name'] == NAME for row in leaf)
                and {row['ecs'] for row in leaf} == leaf_subnets,
                'pinned scope leaf work or capped source differs')
        require({(row['name'], row['type']) for row in validation} == CHAIN
                and all(row['ecs'] is None for row in validation), 'pinned scope trust-chain work differs')

        if schedule == 'zero-cap':
            body = struct.pack('!HBB', 1 if family == 4 else 2, 0, 0).hex()
            require([(row['ecs'], row.get('ecs_wire')) for row in leaf]
                    == [(network(lower, 0), body), (None, None)]
                    and len(validation) == len(CHAIN), 'pinned zero-cap upstream sequence differs')

    if schedule == 'zero-cap':
        verify_zero_cap_rows(trial)
        return

    admitted = [set() for _ in SOURCES]
    narrow_times = {}
    elapsed = previous_peer = 0
    for row, expected in zip(trial['rows'], expected_rows(trial), strict=True):
        phase, view, client, prefix, variant, scope, echo, published = expected
        result = dict(phase=phase, view=view, request=dict(address=client, source=prefix),
                      address=answer(view, variant), ad=True, rcode=0,
                      ecs=dict(address=str(ipaddress.ip_network(network(client, echo)).network_address),
                               source=echo, scope=scope))
        require(json.dumps({key: row[key] for key in result}, sort_keys=True) == json.dumps(result, sort_keys=True),
                'pinned signed scope wire outcome differs')
        ttl = row['ttl']
        require(type(ttl) is int and 0 < ttl <= TTL.get(variant, TTL['broad']),
                'pinned signed scope client TTL differs')
        if published:
            admitted[view].add(published)
        retained = row['retained']
        require(len(retained) == len(admitted[view]), 'pinned signed scope retained count differs')
        ordered = sorted(admitted[view], key=lambda name: answer(view, name))
        for entry, name in zip(retained, ordered, strict=True):
            expired = phase == 'expiry' and name == 'narrow'
            require(entry['address'] == answer(view, name) and entry['scope'] == network(lower, scopes[name])
                    and entry['proof'] == 'Secure' and entry['expired'] is expired
                    and type(entry['ttl']) is int
                    and (entry['ttl'] == 30 if expired else 0 < entry['ttl'] <= TTL.get(name, TTL['broad'])),
                    'pinned signed scope retained entry differs')
        now, peer = row['elapsed_ms'], row['peer_queries']
        require(type(now) is int and now >= elapsed and type(peer) is int and peer >= previous_peer,
                'pinned signed scope timing or peer counter differs')
        if phase == 'cold' and variant == 'narrow':
            narrow_times[view] = now
        if phase == 'expiry':
            require(now - narrow_times[view] >= TTL['narrow'] * 1000, 'pinned expiry lookup preceded narrow lifetime')
        if phase in ('overlap', 'expiry', 'reuse-exact', 'prime-covering', 'prefer-covering'):
            require(peer == previous_peer, 'pinned scope warm lookup caused peer work')
        elif schedule == 'exact':
            require(peer > previous_peer, 'pinned exact-source cold lookup omitted peer work')
        elapsed, previous_peer = now, peer
    require(previous_peer == len(trial['queries']), 'pinned signed scope peer work was unobserved by the schedule')


def verify_zero_cap_rows(trial):
    family = trial['family']
    zero_network = network(SUBNETS[family][0], 0)
    zero = str(ipaddress.ip_network(zero_network).network_address)
    elapsed = previous_peer = 0
    for row, step in zip(trial['rows'], zero_cap_steps(family), strict=True):
        explicit_zero = step.phase == 'explicit-source-zero'
        extra_work = len(CHAIN) + 1 if step.cold else int(explicit_zero)
        result = dict(phase=step.phase, view=step.view,
                      request=dict(address=step.client, source=step.source),
                      address=answer(step.view, step.variant), ad=True, rcode=0,
                      ecs=dict(address=zero if step.cold else step.client,
                               source=0 if step.cold else step.source, scope=0))
        require(json.dumps({key: row[key] for key in result}, sort_keys=True)
                == json.dumps(result, sort_keys=True), 'pinned zero-cap client reply differs')
        require(type(row['peer_queries']) is int and row['peer_queries'] == previous_peer + extra_work,
                'pinned zero-cap peer work differs')
        now = row['elapsed_ms']
        require(type(now) is int and now >= elapsed
                and type(row['ttl']) is int and 0 < row['ttl'] <= TTL['broad'],
                'pinned zero-cap timing or reply TTL differs')
        retained = row['retained']
        expected_scopes = {zero_network, None} if explicit_zero else {zero_network}
        require(len(retained) == len(expected_scopes)
                and {entry['scope'] for entry in retained} == expected_scopes
                and all(entry['address'] == result['address'] and entry['proof'] == 'Secure'
                        and entry['expired'] is False
                        and type(entry['ttl']) is int and 0 < entry['ttl'] <= TTL['broad']
                        for entry in retained), 'pinned zero-cap retained cache entries differ')
        elapsed, previous_peer = now, row['peer_queries']
    require(previous_peer == len(trial['queries']), 'pinned zero-cap peer work was unobserved')


def verify(record):
    revision = record['source_commit']
    require(record['case'] == 'S05-ECS-001' and record['dotnet'] == '10.0.405'
            and record['dnspython'] == '2.9.2' and record['h2'] == '4.3.0'
            and re.fullmatch('[a-f0-9]{64}', record['runner_sha256'])
            and record['tools_tree'] == git('rev-parse', f'{revision}:tools/reference')
            and record['assembly_reference_sha256'] == hashlib.sha256(REFERENCE.read_bytes()).hexdigest(),
            'pinned scope source or assembly reference differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', revision, 'HEAD'], cwd=ROOT, check=True)
    assemblies = json.loads(REFERENCE.read_bytes())['provenance']['assemblies']
    selection = record.get('schedule_set')
    require(selection in (None, 'zero-cap'), 'pinned scope schedule set differs')
    schedules = (('zero-cap', None),) if selection == 'zero-cap' else (
        ('overlap', 'narrow'), ('overlap', 'broad'), ('exact', None))
    profiles = [(transport, family, schedule, first) for transport in ('dot', 'doh') for family in SUBNETS
                for schedule, first in schedules for _ in range(2)]
    pids, anchors = set(), set()
    for trial, expected in zip(record['trials'], profiles, strict=True):
        anchor = trial['anchor_sha256']
        require(tuple(trial[key] for key in ('transport', 'family', 'schedule', 'first')) == expected
                and trial['namespace'] != trial['outer_namespace']
                and all(re.fullmatch(r'net:\[[0-9]+\]', trial[key]) for key in ('namespace', 'outer_namespace'))
                and re.fullmatch('[a-f0-9]{64}', anchor) and anchor not in anchors,
                'pinned scope profile, isolation or root identity differs')
        anchors.add(anchor)
        verify_trial(trial, assemblies)
        ids = {identity['process'] for identity in trial['identities']}
        require(len(ids) == len(SOURCES) and not pids.intersection(ids), 'reused pinned scope process')
        pids.update(ids)
