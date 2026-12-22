"""Verify Q043 signed ECS against the fixture schedules."""

import hashlib
import ipaddress
import json
import re
import struct
import subprocess
from typing import NamedTuple

from compare_policy_lists import require
from observe_bind_ecs_views import POOL, PROBE, ROOT, committed, git, overlay
from runtime_source import validate_runtime_source


NAME = 'lab.example.com.'
TTL = {'narrow': 4, 'broad': 60}
EXACT_VARIANTS = ('exact', 'shorter', 'covering')
SCHEDULES = ('overlap', 'exact', 'zero-cap')
SUBNETS = {
    4: ('198.51.100.10', '198.51.100.190', 24, 25),
    6: ('2001:db8:1:100::10', '2001:db8:1:1d0::10', 56, 57),
}
CLIENTS = ('127.0.0.31', '127.0.0.32')
SOURCES = ('2001:db8::22', '2001:db8::23')
CHAIN = {('.', 'DNSKEY'), ('com.', 'DS'), ('com.', 'DNSKEY'), ('example.com.', 'DS'),
         ('example.com.', 'DNSKEY'), (NAME, 'DS'), (NAME, 'DNSKEY')}


def answer(view, variant):
    offset = ('narrow', 'broad', *EXACT_VARIANTS).index(variant)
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


class ScopedRead(NamedTuple):
    phase: str
    view: int
    client: str
    source: int
    variant: str
    scope: int
    cold: bool


def exact_steps(family):
    lower, _, broad, narrow = SUBNETS[family]
    client_exact = str(ipaddress.ip_network((lower, broad), strict=False).network_address)
    client_shorter = str(ipaddress.ip_network((lower, broad - 1), strict=False).network_address)
    host = ipaddress.ip_address(lower).max_prefixlen
    for view in range(len(CLIENTS)):
        yield ScopedRead('prime-exact', view, client_exact, broad, 'exact', narrow, True)
        yield ScopedRead('reuse-exact', view, client_exact, broad, 'exact', narrow, False)
        yield ScopedRead('prime-shorter', view, client_shorter, broad - 1, 'shorter', narrow, True)
        yield ScopedRead('prime-covering', view, lower, host, 'covering', broad, True)
        yield ScopedRead('prefer-covering', view, client_exact, broad, 'covering', broad, False)


def zero_cap_steps(family):
    lower = SUBNETS[family][0]
    other, zero = ('203.0.113.190', '0.0.0.0') if family == 4 else ('2001:db8:2:1d0::10', '::')
    host = ipaddress.ip_address(lower).max_prefixlen
    for view in range(len(CLIENTS)):
        yield ScopedRead('prime-capped', view, lower, host, 'broad', 0, True)
        yield ScopedRead('reuse-disjoint', view, other, host, 'broad', 0, False)
        yield ScopedRead('explicit-source-zero', view, zero, 0, 'broad', 0, False)


def scoped_schedule(family, schedule):
    if schedule == 'zero-cap':
        return 0, zero_cap_steps(family)
    return SUBNETS[family][3], exact_steps(family)


def network(address, prefix):
    return str(ipaddress.ip_network((address, prefix), strict=False))


def check_peer(trial, subnets, transport, *, require_wire=False):
    queries = trial['queries']
    require(all(row['source'] in SOURCES
                and row.get('transport', None if require_wire else 'dot') == transport
                for row in queries), 'encrypted ECS peer source or transport differs')
    require(all(row.get(flag, not require_wire) is True for row in queries
                for flag in ('rd', 'cd', 'do')), 'encrypted ECS peer validation flags differ')
    for view, source in enumerate(SOURCES):
        peer = [row for row in queries if row['source'] == source]
        leaf = [row for row in peer if row['type'] == 'A']
        validation = [row for row in peer if row['type'] != 'A']
        require(all(row['name'] == NAME for row in leaf)
                and {row['ecs'] for row in leaf} == subnets and len(leaf) == len(subnets),
                f'view {view} cold leaf subnets differ')
        require({(row['name'], row['type']) for row in validation} == CHAIN
                and all(row['ecs'] is None for row in validation), 'signed ECS trust-chain work differs')


def check_trial(trial, observed, transport='dot', *, require_wire=False):
    family, first = trial['family'], trial['first']
    require(type(family) is int and family in SUBNETS and first in TTL, 'overlap profile differs')
    replies = trial['replies']
    require(len(replies) == 8, 'missing overlap reads')
    narrow_time = {}
    previous_time = -1
    host_prefix = ipaddress.ip_address(SUBNETS[family][0]).max_prefixlen
    for row, (phase, view, client, variant, scope) in zip(replies, steps(family, first), strict=True):
        require(json.dumps([row[k] for k in ('phase', 'view', 'client', 'address', 'scope', 'ad', 'rcode')],
                           sort_keys=True) == json.dumps(
            [phase, view, client, answer(view, variant), scope, True, 0], sort_keys=True),
                'signed overlap client outcome differs')
        if require_wire or 'source' in row:
            require(type(row.get('source')) is int and row['source'] == host_prefix,
                    'signed overlap client ECS source differs')
        now = row['elapsed_ms']
        require(type(now) is int and now >= previous_time and type(row['ttl']) is int
                and 0 < row['ttl'] <= TTL[variant], 'signed overlap lifetime differs')
        previous_time = now
        if phase == 'cold' and variant == 'narrow':
            narrow_time[view] = now
        if phase == 'expiry':
            require(now - narrow_time[view] >= TTL['narrow'] * 1000, 'expiry read preceded narrow TTL')
    lower, upper, _, cap = SUBNETS[family]
    check_peer(trial, {network(client, cap) for client in (lower, upper)}, transport,
               require_wire=require_wire)
    require(all(type(row['peer_queries']) is int and row['peer_queries'] == len(trial['queries'])
                    for row in replies[3:]), 'warm or expiry lookup contacted the peer')
    snapshots = trial['cache']
    require(len(snapshots) == (len(replies) if observed else 0), 'signed overlap cache observations missing')
    for index, (row, reply) in enumerate(zip(snapshots, replies)):
        scope, phase = reply['scope'], reply['phase']
        subnet = network(reply['client'], scope)
        # On expiry the outgoing key again matches that view's narrow entry.
        entries = 3 - reply['view'] if phase == 'expiry' else min(index + 1, 4)
        flights = int(phase == 'cold' and index % 2 == 0)
        require(json.dumps(row, sort_keys=True) == json.dumps(dict(
            pid=trial['daemon_pid'], client=reply['client'], route=reply['view'],
            entries=entries, failures=0, flights=flights, selected=dict(
                route=reply['view'], network=subnet, covering=True, scope=scope,
                ttl=TTL['broad' if scope == SUBNETS[family][2] else 'narrow'],
                fresh=True, diagnostic=False, stale_allowed=True, retry_set=False,
                cached_hit=phase != 'cold')), sort_keys=True), 'signed overlap selected cache entry differs')


def check_scoped(trial, observed, transport, schedule, *, require_wire=False):
    family = trial['family']
    require(type(family) is int and family in SUBNETS and trial['first'] is None,
            'signed scoped profile differs')
    cap, reads = scoped_schedule(family, schedule)
    expected = list(reads)
    subnets = {network(step.client, min(step.source, cap)) for step in expected if step.cold}
    check_peer(trial, subnets, transport, require_wire=require_wire)
    if cap == 0:
        body = struct.pack('!HBB', 1 if family == 4 else 2, 0, 0).hex()
        require(all(row.get('ecs_wire') == body for row in trial['queries'] if row['type'] == 'A'),
                'signed zero-cap ECS option must contain only family and zero prefixes')
    peers, entries, previous_time = 0, 0, -1
    for row, step in zip(trial['replies'], expected, strict=True):
        require(json.dumps([row[k] for k in ('phase', 'view', 'client', 'source', 'address', 'scope', 'ad', 'rcode')])
                == json.dumps([step.phase, step.view, step.client, step.source, answer(step.view, step.variant),
                               step.scope, True, 0]), 'signed scoped client outcome differs')
        require(type(row['elapsed_ms']) is int and row['elapsed_ms'] >= previous_time
                and type(row['ttl']) is int and 0 < row['ttl'] <= TTL['broad'],
                'signed scoped lifetime differs')
        previous_time = row['elapsed_ms']
        count = row['peer_queries']
        require(type(count) is int and (count > peers if step.cold else count == peers),
                'signed scoped lookup peer work differs')
        peers = count
    require(peers == len(trial['queries']), 'signed scoped peer work was unobserved by the schedule')
    snapshots = trial['cache']
    require(len(snapshots) == (len(expected) if observed else 0), 'signed scoped cache observations missing')
    for row, step in zip(snapshots, expected):
        entries += int(step.cold)
        covering = step.scope <= min(step.source, cap)
        client = ipaddress.ip_address(CLIENTS[step.view])
        lookup = str(client) if client in ipaddress.ip_network((step.client, step.source)) else step.client
        require(json.dumps(row, sort_keys=True) == json.dumps(dict(
            pid=trial['daemon_pid'], client=lookup, route=step.view, entries=entries, failures=0,
            flights=0, selected=dict(
                route=step.view, network=network(step.client, step.scope if covering else step.source),
                covering=covering, scope=step.scope, ttl=TTL['broad'], fresh=True, diagnostic=False,
                stale_allowed=True, retry_set=False, cached_hit=not step.cold)), sort_keys=True),
                'signed scoped selected cache entry differs')


def check_schedule(trial, observed, transport, schedule, *, require_wire):
    if schedule == 'overlap':
        check_trial(trial, observed, transport, require_wire=require_wire)
    else:
        check_scoped(trial, observed, transport, schedule, require_wire=require_wire)


def verify(record, *, require_current=True, require_wire=True):
    transport = record['transport']
    schedule = record.get('schedule', 'overlap')
    require(record['case'] == 'S05-ECS-001' and transport in ('dot', 'doh')
            and schedule in SCHEDULES and record['dnspython'] == '2.9.2'
            and (transport == 'dot' or record.get('h2') == '4.3.0'), 'signed ECS record identity differs')
    commit = record['source_commit']
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['tools_tree'] == git('rev-parse', f'{commit}:tools/reference')
            and hashlib.sha256(overlay(committed(commit, POOL), committed(commit, PROBE)).encode()).hexdigest()
            == record['overlay_sha256'], 'signed overlap observer provenance differs')
    orders = TTL if schedule == 'overlap' else (None,)
    expected = [(family, first) for family in SUBNETS for first in orders for _ in range(2)]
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
            check_schedule(trial, observed, 'h2' if transport == 'doh' else 'dot', schedule,
                           require_wire=require_wire)
    require(record['stock']['daemon_sha256'] != record['observer']['daemon_sha256'],
            'signed overlap observer used the stock executable')
