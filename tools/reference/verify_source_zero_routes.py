"""Verify source-zero route comparisons without optional capture dependencies."""

from collections import Counter
import hashlib
import json
from pathlib import Path

from replay_resolver_service import require
from source_zero_routes_case import ROOT, load_spec

FOLDER = ROOT / 'evidence/s05/source-zero-routes'


def compare_parent(record):
    spec = load_spec()
    reference = json.loads((ROOT / spec['parent_reference']).read_bytes())
    parent, = reference['trials']
    assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in reference['provenance']['assemblies']}
    baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
    expected = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in baseline['provenance']['assemblies']}
    count = 0
    for row in record['results']:
        require(record['role'] == 'original' and record['position'] == 'legacy' and row['loaded_assemblies'] == expected and
                all(row['loaded_assemblies'][name] == value for name, value in assemblies.items()),
                'source-zero parent original identity differs')
        previous = 0
        for index, (reply, cache) in enumerate(zip(row['replies'], row['retained'], strict=True)):
            require(reply['phase'] == parent['step_ids'][index] and reply['id'] == 33000 + index and
                    reply['query_sha256'] == hashlib.sha256(bytes.fromhex(parent['client_queries'][index])).hexdigest() and
                    reply['peer_queries'] - previous == parent['peer_requests'][index] and
                    reply['rcode'] == 0 and reply['ad'] is reply['cd'] is reply['do'] is False,
                    'source-zero parent client schedule, flags or peer work changed')
            previous = reply['peer_queries']
            require(len(reply['answers']) == 1 and reply['answers'][0]['type'] == 'A' and
                    reply['answers'][0]['address'] == parent['client_addresses'][index] and
                    115 <= reply['answers'][0]['ttl'] <= 120 and
                    (None if reply['ecs'] is None else reply['ecs']['scope']) == parent['client_scopes'][index],
                    'source-zero parent answer, TTL or public scope changed')
            retained = [dict(scope=r['scope'], address=r['address'], expired=r['expired']) for r in cache if r['type'] == 'A']
            require(Counter(tuple(sorted(r.items())) for r in retained) ==
                    Counter(tuple(sorted(r.items())) for r in parent['retained_cache'][index]),
                    'source-zero parent retained cache changed')
            count += 1
        leaf = [query for query in row['queries'] if query['type'] == 'A']
        require(len(leaf) == 2 and (leaf[0]['ecs'] is not None) is parent['source_zero_upstream_ecs'] and
                leaf[1]['ecs']['source'] == parent['ordinary_upstream_ecs_source'], 'source-zero parent disclosure changed')
    require(count == 8, 'source-zero parent repeats missing')
    return dict(compared_replies=count, compared_original_processes=2, parent_input_sha256=spec['parent_input_sha256'],
                parent_reference_sha256=spec['parent_reference_sha256'], result='matching common original inputs')
