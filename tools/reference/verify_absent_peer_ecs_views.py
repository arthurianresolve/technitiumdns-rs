"""Verify scope-zero replies and view isolation for genuinely absent peer ECS."""

from collections import Counter
import json

from absent_peer_ecs_views_case import ROOT, INPUT, load_spec, source_paths
from replay_resolver_service import require
from ecs_capture_slot import ecs_slot
from ecs_route_reports import paired_comparison, validated_routes
from reviewed_evidence import verify_group
import verify_short_source_views as views


FOLDER = ROOT / 'evidence/s05/absent-peer-ecs-views'
RUST_SHA = {
    '608c18b5': '2d48a2a386d38adfc08e9d9ccd6075362c046ca0b59144acfcb60ef14b5c11bc',
    'd91aae8d': '19aa3e690e0edeb13947e1cd1548af70b09f47c32d4ab066225e2697d6d061f8',
    'a7330b6f': '6e2fce2b98d1a0a86af906cede6b48644697818df115e7e25f95939a12f9b81a',
    '0ffdc971': 'b947c90c17a3c5fa9263490a3eefe80bf7f5b077fe35f255c1eef9f14d3eb7f5',
    'b142287c': 'a938d8c20a836a8c6cad11524d0e70b1723cd59d2b6ef5b0362406701490065a',
    'ee75756b': 'ebeb556a507635ea8a22f43f3aaddffc04b2cccf46b1ee4091b4f0d2e998d650',
}
COMPARISON_SHA = {
    '608c18b5': '4ff48d15c4f62e88813861082c16fef22cdc7a0e7ed687fb0f79260b177da43f',
    'd91aae8d': '22410ff90e7420a4365d87e19148829a00c01c2f398bf2186518aa983398c666',
    'a7330b6f': '4ff48d15c4f62e88813861082c16fef22cdc7a0e7ed687fb0f79260b177da43f',
    '0ffdc971': '506e8a3aaa2d0657ea8fd46e9bbc0575dcb4def8ffb8ed95af53ba49e9f31b7f',
    'b142287c': '506e8a3aaa2d0657ea8fd46e9bbc0575dcb4def8ffb8ed95af53ba49e9f31b7f',
    'ee75756b': '506e8a3aaa2d0657ea8fd46e9bbc0575dcb4def8ffb8ed95af53ba49e9f31b7f',
}
GROUP_SHA = '56e8e021651eddbd3699c90b5d3f7f0966e1dfccdef0d481c9bfe476cc937b94'


def validate(record, role, position, *, require_current=True):
    return views.validate(record, role, position, spec=load_spec(), paths=source_paths, input_path=INPUT, require_current=require_current)


def compare_parent(records):
    scopes, ttl_changes, maximum_ttl_delta = Counter(), 0, 0
    source_commits = set()
    for parent in load_spec()['parent_originals']:
        old = json.loads((ROOT / parent['path']).read_bytes())
        views.validate(old, 'original', parent['position'])
        new = records[parent['position']]
        source_commits.add(old['source_commit'])
        for a, b in zip(old['results'], new['results'], strict=True):
            require(a['process'] != b['process'] and a['anchor_sha256'] != b['anchor_sha256'],
                    'absent-ECS original control reused the prior process or synthetic anchor')
            require([query['query_sha256'] for query in a['replies']] == [query['query_sha256'] for query in b['replies']],
                    'absent-ECS original common client inputs differ')
            require([{key: value for key, value in query.items() if key not in ('query_sha256', 'reply_sha256')}
                     for query in a['queries']] ==
                    [{key: value for key, value in query.items() if key not in ('query_sha256', 'reply_sha256')}
                     for query in b['queries']], 'absent-ECS original common peer queries differ')
            for index, (left, right) in enumerate(zip(a['replies'], b['replies'], strict=True)):
                require({key: value for key, value in left.items() if key not in ('held', 'reply_sha256', 'answers', 'ecs')} ==
                        {key: value for key, value in right.items() if key not in ('held', 'reply_sha256', 'answers', 'ecs')} and
                        [{key: value for key, value in answer.items() if key != 'ttl'} for answer in left['answers']] ==
                        [{key: value for key, value in answer.items() if key != 'ttl'} for answer in right['answers']],
                        'absent-ECS original common response fields, signatures or work counts differ')
                if left['ecs'] != right['ecs']:
                    require(index == 0 and a['validating'] and
                            {left['ecs']['scope'], right['ecs']['scope']} == {0, 32 if a['family'] == 4 else 128} and
                            {key: value for key, value in left['ecs'].items() if key != 'scope'} ==
                            {key: value for key, value in right['ecs'].items() if key != 'scope'},
                            'absent-ECS original common scope changed outside the measured first-response variation')
                    scopes[f'{left["ecs"]["scope"]}->{right["ecs"]["scope"]}'] += 1
                for x, y in zip(left['answers'], right['answers'], strict=True):
                    delta = abs(x['ttl'] - y['ttl'])
                    require(delta <= 1, 'absent-ECS original common TTL differs beyond one second')
                    maximum_ttl_delta = max(maximum_ttl_delta, delta)
                    ttl_changes += int(delta > 0)
    return dict(schema=1, compared_profiles=192, compared_replies=960, parent_source_commits=sorted(source_commits),
                first_validating_scope_changes=dict(sorted(scopes.items())), changed_rrset_ttls=ttl_changes,
                maximum_ttl_delta=maximum_ttl_delta, other_typed_fields='equal',
                note='independent fresh fixture keys and wire hashes retained; no scope rewriting')


@ecs_slot()
def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'parent-comparison.json'] + [folder / f'{role}-{position}.json'
        for role in ('original', 'stock', 'observer') for position in load_spec()['positions']]
    paths.append(folder / 'comparison.json')
    verify_group(ROOT, paths, GROUP_SHA, 'absent-peer-ECS view comparison')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current, legacy=False)
    parent = compare_parent({position: records['original', position] for position in load_spec()['positions']})
    require(parent == json.loads((folder / 'parent-comparison.json').read_bytes()), 'absent-ECS original parent comparison differs')
    expected = paired_comparison(folder, COMPARISON_SHA, require_current=require_current)
    require(views.comparison(records, spec=load_spec()) == expected,
            'absent-peer-ECS comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'absent-peer-ECS replies, private view state and refresh replacement verified.')
