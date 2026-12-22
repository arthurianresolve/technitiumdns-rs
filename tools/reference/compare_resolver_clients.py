"""Independently decode the Rust UDP exchanges and check pinned original results."""
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_validation import packet, same_record
from policy_report_wire import record_sections, report_text, sections
from resolver_spike_expected import expected as spike_expected
from reviewed_evidence import iterative_queries

FOLDER = Path(__file__).resolve().parents[2] / 'evidence/s05'


def load(stem):
    return json.loads((FOLDER / f'resolver-{stem}.json').read_bytes())


def decode(exchange, query, offset, spec, reply_do):
    wire = bytes(exchange['response'])
    records, _, _ = record_sections(wire)
    ident, flags = struct.unpack_from('!HH', wire)
    _, _, additional = sections(wire)
    _, ede = report_text((), additional)
    row = dict(id=ident, phase=query['phase'], query_hex=bytes(exchange['request']).hex(),
               response_hex=wire.hex(), rcode=flags & 15, ad=bool(flags & 32), cd=bool(flags & 16),
               answers=[rr.kind for rr in records], ede=ede, peer_queries=exchange['peer_queries'])
    require(all(0 < rr.ttl <= 60 for rr in records), 'client record TTL outside fixture lifetime')
    return packet(row, query, offset, spec, reply_do=reply_do)


def compare(captured):
    cases = []
    for mode, stem in [(False, 'iterative'), (True, 'validation')]:
        spec, report = load(stem + '-inputs'), load(stem + '-reference')
        for original in report['trials']:
            cases.append((mode, spec, original))
    require(len(cases) == len(captured) == 13, 'client matrix differs')
    for candidate, (forwarding, spec, original) in zip(captured, cases, strict=True):
        scenario, validation = original['scenario'], original['validation']
        label = f"{spec['case']} {scenario} validation={validation}"
        require(candidate['scenario'] == scenario and candidate['validation'] is validation
                and candidate['forwarding'] is forwarding, f'client trial identity differs for {label}')
        peer = candidate['peer']
        for offset, (exchange, query, expected) in enumerate(zip(
                candidate['exchanges'], spec['queries'], original['replies'], strict=True)):
            actual = decode(exchange, query, offset, spec, forwarding or validation)
            require(actual.pop('peer_queries') == len(peer), f'provider re-queried for {label}')
            verdict = {k: v for k, v in expected.items() if k != 'peer_queries'}
            require(same_record(actual, verdict), f'{label} different client observation {actual}, expected {verdict}')
        print(label, 'matched cold, warm and CD replies. Peer requests', len(peer), 'original', len(original['peer']))
        if forwarding:
            baseline = spike_expected('forwarded-validation')['trials']
            raw = next(x for x in baseline if x['scenario'] == scenario and x['validation'] is validation)
            expected_peer = [dict(row, cd=validation) for row in raw['cold_queries']]
        else:
            chain = iterative_queries('hickory', scenario, validation)
            expected_peer = [dict(row, listener=f'127.0.0.{octet}:53')
                             for row, octet in zip(chain, [12, 13, 14, 15, 15, 14, 14, 13, 13, 12, 12])]
        require(same_record(peer, expected_peer), f'client peer destination or flags differ for {label}: {peer}')
    print('All 39 client replies matched. No extra warm or checking-disabled requests.')


if __name__ == '__main__':
    compare(json.loads(Path(sys.argv[1]).read_bytes()))
