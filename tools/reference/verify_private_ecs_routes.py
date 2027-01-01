"""Verify private ECS route observations and the peer's public-prefix controls."""

import hashlib
import json
from pathlib import Path
import subprocess
import re

from observe_s05_cache import POOL, PROBE, overlay, validate_snapshots
from replay_private_ecs_routes import RECIPES, ROOT, cases
from replay_resolver_service import require
from s05_cache_builds import reports, validate_build
from runtime_qualification import qualify_runtime_source as validate_runtime_source


FOLDER = ROOT / 'evidence/s05/private-routes'


def validate(record, variant, *, require_current=True, pinned_package=False):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == 'S05-ECS-001', 'private ECS case identity differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    def historical(path):
        return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)
    require(record['collector_sha256'] == hashlib.sha256(historical(
        'tools/reference/replay_private_ecs_routes.py')).hexdigest(), 'private ECS collector source differs')
    exported = 'exporter_sha256' in record
    if exported:
        exporter = subprocess.check_output(['git', 'show', record['export_source_commit'] +
                                            ':tools/reference/export_private_ecs_routes.py'], cwd=ROOT)
        require(record['exporter_sha256'] == hashlib.sha256(exporter).hexdigest() and
                re.fullmatch('[a-f0-9]{64}', record['raw_report_sha256']),
                'private ECS normalization source differs')
    validate_build(record, variant, current=require_current, pinned_package=pinned_package)
    coverage = record.get('coverage', 'standard')
    expected_cases = [(route, validating, recipe[0]) for route, validating, recipe in cases(coverage)]
    if coverage == 'tcp':
        require(record['tcp_peer_sha256'] == hashlib.sha256(historical(
            'tools/reference/s05_tcp_peer.py')).hexdigest(), 'TCP signing relay source differs')
    rows = record['results']
    require([(row['route'], row['validating'], row['recipe']) for row in rows] == expected_cases,
            'private ECS route or source case missing')
    pids = {row['pid'] for row in rows}
    require(len(pids) == len(rows) and all(type(pid) is int and pid > 0 for pid in pids),
            'private ECS daemon process reused')
    recipes = {row[0]: row for row in RECIPES}
    for row in rows:
        public = row['recipe'].startswith('public-')
        explicit = recipes[row['recipe']][3]
        ecs = None
        if explicit:
            ipv6 = ':' in explicit[0]
            ecs = dict(family=2 if ipv6 else 1, source=explicit[1],
                       scope=(56 if ipv6 else 24) if public else 0, address=explicit[0])
        expected = dict(address='192.0.2.1', signatures=[15], ad=row['validating'], do=True, ecs=ecs)
        require(row['replies'] == [expected, expected], 'private ECS client result differs')
        trace = row['peer']
        require(row['cold_peer_queries'] == len(trace) == (8 if row['validating'] else 1) and
                row['warm_peer_queries'] == 0, 'private ECS peer work differs')
        if coverage == 'tcp':
            require(row['tcp_relay'] == dict(queries=len(trace), source='127.0.0.22', errors=[]),
                    'TCP framing or source binding differs')
        require(all('ecs_request' in request or 'ecs' in request for request in trace),
                'private ECS peer observer missing')
        observed_ecs = any(request.get('ecs_request') is not None or request.get('ecs') is True
                           for request in trace)
        require(observed_ecs is public and row['peer_ecs'] is public,
                'private source disclosure or public control differs')
        require(all(request['source'] == '127.0.0.22' and request['do'] is True
                    for request in trace), 'private ECS source or upstream DO differs')
        if exported:
            for request in trace:
                require('request_hex' not in request and 'response_hex' not in request,
                        'raw peer packets found in normalized evidence')
                if 'wire' in request:
                    require(request['wire'] == dict(name='lab.example.com', type=1, record_class=1,
                                                    id_correlated=True, query_do=True, rcode=0,
                                                    address='192.0.2.1', covered_type=1,
                                                    signature_algorithm=15), 'public peer wire summary differs')
                    require(set(request['wire_sha256']) == {'request', 'response'} and
                            all(re.fullmatch('[a-f0-9]{64}', value)
                                for value in request['wire_sha256'].values()), 'public peer wire digest invalid')
        if row['route'].startswith(('dot-', 'doh-')):
            transport, alpn = ('dot', None) if row['route'].startswith('dot-') else ('doh2', 'h2')
            require(all(request['transport'] == transport and request['alpn'] == alpn and
                        request['sni'] == 'peer.lab.example.com' for request in trace),
                    'private ECS encrypted route differs')
    snapshots = record['snapshots']
    if variant == 'stock':
        require(snapshots == [], 'stock emitted private ECS snapshots')
        return
    expected_overlay = overlay(historical(POOL).decode(), historical(PROBE).decode()).encode()
    require(record['overlay_sha256'] == hashlib.sha256(expected_overlay).hexdigest(),
            'private ECS observation overlay differs')
    validate_snapshots(snapshots)
    require({snapshot['pid'] for snapshot in snapshots} == pids, 'private ECS observer process differs')
    for row in rows:
        selected = [snapshot for snapshot in snapshots if snapshot['pid'] == row['pid']
                    and snapshot['name'] == 'lab.example.com.']
        require(len(selected) == 2 and sorted(snapshot['event'] for snapshot in selected) == ['publish', 'warm'],
                'private ECS publication or warm selection missing')
        for snapshot in selected:
            entries = [entry for entry in snapshot['entries'] if entry['name'] == 'lab.example.com.']
            require(len(entries) == 1 and snapshot['failure_count'] == 0,
                    'private ECS answer publication or failure state differs')
            entry = entries[0]
            require(entry['validating'] is row['validating'] and entry['need_signatures'] is True,
                    'private ECS validation partition differs')
            require((entry['network'] is not None) is row['peer_ecs'],
                    'private ECS unscoped admission or public control differs')
            if snapshot['event'] == 'warm':
                require(entry['selected'] is True, 'private ECS warm answer identity differs')


def verify(folder=FOLDER, *, require_current=True, pinned_package=False):
    require(type(pinned_package) is bool, 'private ECS pinned package mode must be boolean')
    runs = reports(folder, current=True if pinned_package else require_current)
    expected = {'private-routes': 'standard', 'private-tcp-routes': 'tcp',
                'private-additional-routes': 'additional'}[folder.name]
    records, pids = [], set()
    for variant in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            record = runs[f'{variant}-{repeat}']
            validate(record, variant, require_current=require_current,
                     pinned_package=pinned_package)
            require(record.get('coverage', 'standard') == expected, 'wrong private ECS route schedule')
            require(not (require_current or pinned_package) or 'exporter_sha256' in record,
                    'private ECS export missing')
            ids = {row['pid'] for row in record['results']}
            require(pids.isdisjoint(ids), 'private ECS process reused across captures')
            pids.update(ids)
            rows = []
            for row in record['results']:
                normalized = {key: value for key, value in row.items() if key != 'pid'}
                normalized['peer'] = [{key: value for key, value in request.items() if key != 'wire_sha256'}
                                      for request in row['peer']]
                rows.append(normalized)
            if records:
                require(rows == records[0], 'private ECS stock and observer outcomes differ')
            records.append(rows)
    return len(records[0])


if __name__ == '__main__':
    print(verify(), 'private ECS route/source cases matched twice per executable.')
