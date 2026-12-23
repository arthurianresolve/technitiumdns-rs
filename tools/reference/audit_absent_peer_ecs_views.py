"""Audit absent response ECS independently from the normalized scope-zero reply."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import dns.edns
import dns.message

from absent_peer_ecs_views_case import load_spec, workload
from audit_short_source_ecs import audit_capture
from audit_short_source_ecs import sha
from audit_short_source_views import audit_trial as audit_view_trial
from replay_resolver_service import require
from verify_absent_peer_ecs_views import FOLDER, validate


def audit_trial(row, folder, role, position):
    audit_view_trial(row, folder, role, position, spec=workload(load_spec(), row['family'], row['kind']))
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    peers = [event for event in events if event['event'] == 'peer-exchange']
    require(len(peers) == len(row['queries']) and len(peers) > 0, 'absent-peer-ECS raw positive peer control missing')
    for event in peers:
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(not reply.options, 'absent-peer-ECS raw response contains an option rather than omitting ECS')


def audit(raw_root, folder=FOLDER):
    count = 0
    for role in ('original', 'stock', 'observer'):
        for position in load_spec()['positions']:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'absent-view-{role}-{position}', audit_trial)
    return count


def controls(raw_root, folder=FOLDER):
    record = json.loads((folder / 'stock-default.json').read_bytes())
    row = copy.deepcopy(next(row for row in record['results'] if row['transport'] == 'udp' and
                             row['family'] == 4 and not row['validating'] and row['kind'] == 'live' and row['repeat'] == 'a'))
    source = raw_root / 'absent-view-stock-default/udp-v4-0-live-a'
    audit_trial(row, source, 'stock', 'default')
    with tempfile.TemporaryDirectory(prefix='absent-peer-control.', dir=raw_root) as temporary:
        trial = Path(temporary) / 'trial'
        shutil.copytree(source, trial)
        events = [json.loads(line) for line in (trial / 'raw.jsonl').read_text().splitlines()]
        event = next(event for event in events if event['event'] == 'peer-exchange')
        query = dns.message.from_wire(bytes.fromhex(event['query_hex']))
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        subnet, = [option for option in query.options if option.otype == dns.edns.ECS]
        reply.use_edns(payload=reply.payload, ednsflags=reply.ednsflags,
                       options=[dns.edns.ECSOption(subnet.address, subnet.srclen, 0)])
        wire = reply.to_wire()
        event['response_hex'] = wire.hex()
        row['queries'][0]['reply_sha256'] = hashlib.sha256(wire).hexdigest()
        (trial / 'raw.jsonl').write_text(''.join(json.dumps(event) + '\n' for event in events))
        row['raw_capture_sha256'] = sha(trial / 'raw.jsonl')
        try:
            audit_trial(row, trial, 'stock', 'default')
        except ValueError as error:
            require(str(error) == 'absent-peer-ECS raw response contains an option rather than omitting ECS',
                    'explicit-zero control failed for an unrelated reason')
        else:
            raise ValueError('explicit peer ECS scope zero was incorrectly accepted as absent ECS')
    return 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    print(audit(args.raw_root), 'absent-peer-ECS view trials audited against retained packets and state.')
    if args.controls:
        print(controls(args.raw_root), 'explicit peer ECS scope-zero substitution rejected after positive raw control.')
