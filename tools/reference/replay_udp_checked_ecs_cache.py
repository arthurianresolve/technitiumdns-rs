"""Replay the frozen six-query signed UDP ECS schedule with cache observations."""

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

import cryptography
from compare_native_validation_ecs import client_reply, peer_packets
from compare_resolver_validation_ecs import signature_metadata
from observe_s05_cache import POOL, PROBE, overlay, sha
from policy_report_wire import record_sections, report_text
import replay_daemon_dnssec as dnssec
import replay_s05_integrated as integrated
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import channel, require
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    'tools/reference/replay_udp_checked_ecs_cache.py',
    'tools/reference/compare_native_validation_ecs.py',
    'tools/reference/compare_resolver_validation_ecs.py',
    'tools/reference/replay_s05_integrated.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-validation-ecs-inputs.json',
    'evidence/s05/resolver-validation-ecs-reference.json',
)


@contextlib.contextmanager
def ecs_daemon(peer, **options):
    view, = options['views']
    route = dict(view['rules'][0]['target'], ecs=True)
    options['views'] = [dict(clients='127.0.0.0/8', default=route)]
    with integrated.integrated_daemon(peer, **options) as (_, listener), channel('127.0.0.31') as client:
        client.connect(listener)
        yield client, listener


def capture(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [row.split(':', 1)[0].strip() for row in
             Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'use a fresh loopback-only namespace')
    require(cryptography.__version__ == '43.0.0', 'use the reviewed development cryptography version')
    inputs = json.loads((ROOT / SOURCES[-2]).read_bytes())
    reference = json.loads((ROOT / SOURCES[-1]).read_bytes())
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dnssec.daemon = ecs_daemon
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), '--validation']
    trials = []
    for scenario in ('signed_ecs', 'altered_signature_ecs'):
        original = next(row for row in reference['trials'] if row['scenario'] == scenario)
        with dnssec.authority('validation', scenario, True) as (client, root, _peer):
            raw, previous = [], 0
            for index, (spec, baseline) in enumerate(zip(inputs['queries'], original['replies'], strict=True)):
                query = bytes.fromhex(baseline['query_hex'])
                client.send(query)
                response = client.recv(4096)
                time.sleep(inputs['observation_ms'] / 1000)
                trace = dnssec.observations(root)
                answers, _, additional = record_sections(response)
                require(len(additional) == 1, 'signed UDP reply OPT missing')
                ecs = parse_ecs_option(additional[0].data)
                if ecs is not None:
                    ecs.pop('family')
                _, ede = report_text((), [(row.kind, row.ttl, row.data) for row in additional])
                flags = struct.unpack_from('!H', response, 2)[0]
                wire = dict(scenario=scenario, phase=spec['phase'], query_hex=query.hex(),
                            response_hex=response.hex())
                row = dict(wire, case=inputs['case'], id=int.from_bytes(response[:2], 'big'),
                           rcode=flags & 15, ad=bool(flags & 32), cd=bool(flags & 16),
                           do=bool(additional[0].ttl & 0x8000),
                           addresses=[str(ipaddress.IPv4Address(answer.data)) for answer in answers
                                      if answer.kind == 1],
                           signature_types=[signature_metadata(answer)['type_covered'] for answer in answers
                                            if answer.kind == 46],
                           answer_types=[answer.kind for answer in answers], ecs=ecs, ede=ede,
                           peer_queries=len(trace), new_leaf=sum(peer['type'] == 1 and
                               peer['name'] == 'lab.example.com.' for peer in trace[previous:]))
                previous = len(trace)
                raw.append((row, wire))
            normalized_peer, leaves, public_key = peer_packets(trace, scenario, inputs)
            replies = [client_reply(row, wire, baseline, spec, index, scenario, inputs, leaves, public_key)
                       for index, ((row, wire), baseline, spec) in enumerate(
                           zip(raw, original['replies'], inputs['queries'], strict=True))]
            trials.append(dict(scenario=scenario, validation=True, replies=replies, peer=normalized_peer,
                               peer_delta_per_query=[1, 0, 1, 0, 8, 0],
                               peer_leaf_signature_validity='valid' if scenario == 'signed_ecs' else 'invalid'))
    observed = os.environ.get('TDNS_SYNTHETIC_CACHE_OBSERVATIONS')
    record = dict(schema=1, case='S05-ECS-001', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer),
                  crypto_version=cryptography.__version__, processes=integrated.process_ids,
                  trials=trials, snapshots=([json.loads(row) for row in Path(observed).read_text().splitlines()]
                                           if observed and Path(observed).exists() else []))
    if args.observer_source:
        expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
        require((args.observer_source / POOL).read_bytes() == expected, 'signed UDP observer differs')
        record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--parent-netns', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--observer-source', type=Path)
    capture(parser.parse_args())
