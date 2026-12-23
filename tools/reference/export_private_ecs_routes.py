"""Export normalized private ECS evidence while retaining raw peer packets locally."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from policy_report_wire import record_sections, read_name, sections
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import require
from verify_private_ecs_routes import ROOT, validate


def sha(data):
    return hashlib.sha256(data).hexdigest()


def summarize_peer(peer):
    if 'request_hex' not in peer:
        require('response_hex' not in peer, 'unpaired raw peer response')
        return
    request, response = (bytes.fromhex(peer.pop(key)) for key in ('request_hex', 'response_hex'))
    name, end = read_name(request, 12)
    require(name == 'lab.example.com' and request[end:end + 4] == bytes([0, 1, 0, 1]) and
            request[:2] == response[:2], 'public control peer question or response ID differs')
    answers, authorities, _ = sections(response)
    require(not authorities and [row[0] for row in answers] == [1, 46] and
            answers[0][2] == bytes([192, 0, 2, 1]) and answers[1][2][:3] == bytes([0, 1, 15]),
            'public control peer answer differs')
    request_options = [row for row in record_sections(request)[2] if row.kind == 41]
    response_options = [row for row in record_sections(response)[2] if row.kind == 41]
    require(len(request_options) == len(response_options) == 1, 'public control peer OPT missing')
    require(parse_ecs_option(request_options[0].data) == dict(family=1, **peer['ecs_request']) and
            parse_ecs_option(response_options[0].data) == dict(family=1, **peer['ecs_response']),
            'public control peer ECS metadata differs from its packet')
    peer['wire'] = dict(name=name, type=1, record_class=1, id_correlated=True,
                        query_do=bool(request_options[0].ttl & 0x8000),
                        rcode=struct.unpack_from('!H', response, 2)[0] & 15,
                        address='192.0.2.1', covered_type=1, signature_algorithm=15)
    peer['wire_sha256'] = dict(request=sha(request), response=sha(response))


def export(source, output, variant):
    raw = source.read_bytes()
    report = json.loads(raw)
    validate(report, variant)
    for row in report['results']:
        for peer in row['peer']:
            summarize_peer(peer)
    report['raw_report_sha256'] = sha(raw)
    report['export_source_commit'] = subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    report['exporter_sha256'] = sha(Path(__file__).read_bytes())
    output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--variant', required=True, choices=('stock', 'observer'))
    args = parser.parse_args()
    export(args.source, args.output, args.variant)
