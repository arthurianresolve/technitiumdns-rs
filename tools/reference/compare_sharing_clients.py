"""Decode the integrated Rust TCP and UDP sharing experiments against Technitium."""
import copy
import json
from pathlib import Path
import sys

from compare_policy_lists import require
from compare_resolver_disconnect import tcp_query
from compare_resolver_sharing import packet
from compare_resolver_validation import same_record

FOLDER = Path(__file__).resolve().parents[2] / 'evidence/s05'


def compare(trials):
    for trial, mode in zip(trials, ('sharing', 'disconnect'), strict=True):
        inputs = json.loads((FOLDER / f'resolver-{mode}-inputs.json').read_bytes())
        expected, = json.loads((FOLDER / f'resolver-{mode}-reference.json').read_bytes())['trials']
        require(same_record(trial['peer_before'], expected['peer_requests_before_release'])
                and same_record(trial['peer_after'], expected['peer_requests_after_release'])
                and trial['published'] is True, f'{mode} peer counts or cache publication differ')
        if mode == 'disconnect':
            require(same_record(tcp_query(bytes(trial['tcp_frame']).hex(), inputs), expected['tcp_query']),
                    'disconnect TCP frame differs')
            phases = ('warm',)
            waiters = 0
        else:
            require(trial['tcp_frame'] is None, 'unexpected TCP query')
            phases = ('first', 'second', 'warm')
            waiters = 1
        require(same_record([trial['waiters_after_deadline'], trial['peak_waiters']], [waiters, waiters + 1]),
                f'{mode} waiter accounting differs')
        for (request, response), phase in zip(trial['exchanges'], phases, strict=True):
            original = expected[phase]
            actual = packet(dict(query_hex=bytes(request).hex(), response_hex=bytes(response).hex()),
                            inputs, original['id'], original['rcode'])
            require(same_record(actual, original), f'{mode} {phase} wire observation differs')
        print(inputs['case'], 'matched caller IDs, client packets, worker state, peer counts and warm reply')


def reject_swapped_ids(trials):
    swapped = copy.deepcopy(trials)
    a, b, _ = swapped[0]['exchanges']
    # Preserve query/response pairing and the entire answer, changing only the two IDs.
    for request_or_response in (0, 1):
        left, right = a[request_or_response], b[request_or_response]
        left[:2], right[:2] = right[:2], left[:2]
    try:
        compare(swapped)
    except ValueError as error:
        require('request identifier differs' in str(error), f'wrong control failure: {error}')
    else:
        raise ValueError('accepted swapped client identifiers')


if __name__ == '__main__':
    observed = json.loads(Path(sys.argv[1]).read_bytes())
    compare(observed)
    reject_swapped_ids(observed)
