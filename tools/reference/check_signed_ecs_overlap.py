"""Verify Q043 signed ECS overlap and expiry against the fixture schedule."""

import hashlib
import ipaddress
import json
import re
import subprocess

from compare_policy_lists import require
from observe_bind_ecs_views import POOL, PROBE, ROOT, committed, git, overlay
from runtime_source import validate_runtime_source


NAME = 'lab.example.com.'
TTL = {'narrow': 4, 'broad': 60}
SUBNETS = {
    4: ('198.51.100.10', '198.51.100.190', 24, 25),
    6: ('2001:db8:1:100::10', '2001:db8:1:1d0::10', 56, 57),
}
CLIENTS = ('127.0.0.31', '127.0.0.32')
SOURCES = ('2001:db8::22', '2001:db8::23')
CHAIN = {('.', 'DNSKEY'), ('com.', 'DS'), ('com.', 'DNSKEY'), ('example.com.', 'DS'),
         ('example.com.', 'DNSKEY'), (NAME, 'DS'), (NAME, 'DNSKEY')}


def answer(view, variant):
    offset = 1 if variant == 'broad' else 0
    return f'192.0.2.{10 * (view + 1) + offset}'


def steps(family, first):
    lower, upper, broad, narrow = SUBNETS[family]
    cold = {'narrow': lower, 'broad': upper}
    second = 'broad' if first == 'narrow' else 'narrow'
    for view in range(len(CLIENTS)):
        for variant in (first, second):
            yield ('cold', view, cold[variant], variant, narrow if variant == 'narrow' else broad)
    for phase, variant, scope in (('overlap', 'narrow', narrow), ('expiry', 'broad', broad)):
        for view in range(len(CLIENTS)):
            yield (phase, view, lower, variant, scope)


def check_trial(trial, observed):
    family, first = trial['family'], trial['first']
    require(type(family) is int and family in SUBNETS and first in TTL, 'overlap profile differs')
    replies = trial['replies']
    require(len(replies) == 8, 'missing overlap reads')
    narrow_time = {}
    previous_time = -1
    for row, (phase, view, client, variant, scope) in zip(replies, steps(family, first), strict=True):
        require(json.dumps([row[k] for k in ('phase', 'view', 'client', 'address', 'scope', 'ad', 'rcode')],
                           sort_keys=True) == json.dumps(
            [phase, view, client, answer(view, variant), scope, True, 0], sort_keys=True),
                'signed overlap client outcome differs')
        now = row['elapsed_ms']
        require(type(now) is int and now >= previous_time and type(row['ttl']) is int
                and 0 < row['ttl'] <= TTL[variant], 'signed overlap lifetime differs')
        previous_time = now
        if phase == 'cold' and variant == 'narrow':
            narrow_time[view] = now
        if phase == 'expiry':
            require(now - narrow_time[view] >= TTL['narrow'] * 1000, 'expiry read preceded narrow TTL')
    for view, source in enumerate(SOURCES):
        lower, upper, _, cap = SUBNETS[family]
        peer = [row for row in trial['queries'] if row['source'] == source]
        leaf = [row for row in peer if row['type'] == 'A']
        validation = [row for row in peer if row['type'] != 'A']
        require(all(row['name'] == NAME for row in leaf)
                and {row['ecs'] for row in leaf}
                == {str(ipaddress.ip_network((client, cap), strict=False)) for client in (lower, upper)}
                and len(leaf) == 2, f'view {view} cold leaf subnets differ')
        require({(row['name'], row['type']) for row in validation} == CHAIN
                and all(row['ecs'] is None for row in validation), 'signed overlap trust-chain work differs')
    require(all(row['source'] in SOURCES for row in trial['queries'])
            and all(type(row['peer_queries']) is int and row['peer_queries'] == len(trial['queries'])
                    for row in replies[3:]), 'warm or expiry lookup contacted the peer')
    snapshots = trial['cache']
    require(len(snapshots) == (len(replies) if observed else 0), 'signed overlap cache observations missing')
    for index, (row, reply) in enumerate(zip(snapshots, replies)):
        scope, phase = reply['scope'], reply['phase']
        network = str(ipaddress.ip_network((reply['client'], scope), strict=False))
        # On expiry the outgoing key again matches that view's narrow entry.
        entries = 3 - reply['view'] if phase == 'expiry' else min(index + 1, 4)
        flights = int(phase == 'cold' and index % 2 == 0)
        require(json.dumps(row, sort_keys=True) == json.dumps(dict(
            pid=trial['daemon_pid'], client=reply['client'], route=reply['view'],
            entries=entries, failures=0, flights=flights, selected=dict(
                route=reply['view'], network=network, covering=True, scope=scope,
                ttl=TTL['broad' if scope == SUBNETS[family][2] else 'narrow'],
                fresh=True, diagnostic=False, stale_allowed=True, retry_set=False,
                cached_hit=phase != 'cold')), sort_keys=True), 'signed overlap selected cache entry differs')


def verify(record, *, require_current=True):
    require(record['case'] == 'S05-ECS-001' and record['transport'] == 'dot'
            and record['dnspython'] == '2.9.2', 'signed overlap record identity differs')
    commit = record['source_commit']
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['tools_tree'] == git('rev-parse', f'{commit}:tools/reference')
            and hashlib.sha256(overlay(committed(commit, POOL), committed(commit, PROBE)).encode()).hexdigest()
            == record['overlay_sha256'], 'signed overlap observer provenance differs')
    expected = [(family, first) for family in SUBNETS for first in TTL for _ in range(2)]
    seen, anchors = set(), set()
    for role, observed in (('stock', False), ('observer', True)):
        binary = record[role]['daemon_sha256']
        require(len(bytes.fromhex(binary)) == 32, 'invalid signed overlap daemon identity')
        for trial, profile in zip(record[role]['trials'], expected, strict=True):
            require((trial['family'], trial['first']) == profile
                    and type(trial['daemon_pid']) is int and trial['daemon_pid'] > 0
                    and trial['daemon_pid'] not in seen
                    and all(re.fullmatch(r'net:\[[0-9]+\]', trial[key]) for key in ('namespace', 'outer_namespace'))
                    and trial['namespace'] != trial['outer_namespace']
                    and re.fullmatch('[a-f0-9]{64}', trial['anchor_sha256'])
                    and trial['anchor_sha256'] not in anchors,
                    'signed overlap profile, process or anchor differs')
            seen.add(trial['daemon_pid'])
            anchors.add(trial['anchor_sha256'])
            check_trial(trial, observed)
    require(record['stock']['daemon_sha256'] != record['observer']['daemon_sha256'],
            'signed overlap observer used the stock executable')
