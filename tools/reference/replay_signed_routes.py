"""S05/S06 signed route comparison for the signature-retaining recursive cache."""
import struct

from compare_resolver_clients import decode, same_record
from policy_report_wire import sections
from replay_daemon_dnssec import authority, extended, observations, request, signed_stale
from replay_recursive_service import recursive_observer
from replay_resolver_service import fixture, question, require


def matrix():
    issues = []
    modes = [('iterative', False), ('validation', False), ('tls', False), ('https', False),
             ('tls', True), ('https', True)]
    for mode, native in modes:
        try:
            compare_mode(mode, native)
        except (ValueError, OSError) as exc:
            issues.append((mode, native, str(exc)))
            print(mode, 'native', native, exc)
    require(not issues, str(issues))


def candidate_reply(row, index, *, iterative=False):
    # Keep frozen .NET observations intact. The fixture peer returns an
    # Ed25519 RRSIG for DO queries except at the unsigned delegation.
    expected = dict(row['replies'][index])
    expected.pop('peer_queries')
    if not row['validation'] and row['scenario'] in ('signed', 'altered_signature', 'wrong_delegation_key'):
        require(expected['answers'] == [1] and expected['signatures'] == [] and expected['ad'] is False,
                'pinned nonvalidating signature baseline changed')
        expected.update(answers=[1, 46], signatures=[dict(type_covered=1, algorithm=15)])
    if iterative and not row['validation'] and row['scenario'] != 'insecure_delegation':
        # A nonvalidating iterative answer carries requested DNSSEC records,
        # but explicitly reports that the resolver did not validate them.
        # The pinned original omitted EDE 33 on both cold and warm replies.
        expected['ede'] = [*expected['ede'], {'code': 33, 'text': ''}]
    return expected


def compare_mode(mode, native=False):
    spec, report = fixture('iterative' if mode == 'iterative' else 'validation')
    require([(r['scenario'], r['validation']) for r in report['trials']] ==
            [(r['scenario'], r['validation']) for r in spec['trials']], 'missing or reordered trial')
    for row in report['trials']:
        validate = row['validation']
        label = (mode, row['scenario'], validate)
        with authority(*label, native=native) as (client, root, _):
            for i in (0, 1, 2, 1):
                query = spec['queries'][i]
                sent = request(client, spec, i, query['cd'])
                reply = client.recv(4096)
                trace = observations(root)
                if i == 0:
                    cold = trace
                    require(cold and all(x['source'] == '127.0.0.22' and not x.get('ecs', False) for x in cold),
                            f'wrong peer source or ECS {cold}')
                    require(sum(x['type'] == 1 for x in cold) == 1, f'terminal retry {cold}')
                    insecure = row['scenario'] == 'insecure_delegation'
                    if mode == 'iterative':
                        attempts = (12 if insecure else 11) if validate else 4
                    else:
                        attempts = (9 if insecure else 8) if validate else 1
                    require(len(cold) == attempts, f'{label} peer count changed: {cold}')
                    if mode == 'iterative':
                        require({x['listener'] for x in cold} == {f'127.0.0.{n}:53' for n in range(12, 16)}
                                and all(not x['rd'] for x in cold), 'incomplete iterative delegation')
                    if mode in ('tls', 'https'):
                        transport = 'dot' if mode == 'tls' else 'doh2'
                        expected = ('peer.lab.example.com', None if mode == 'tls' else 'h2')
                        require(all(x['transport'] == transport and (x['sni'], x['alpn']) == expected
                                    and x['listener'] == '127.0.0.12:8854' and x['do'] is True and x['cd'] is validate
                                    for x in cold), f'encrypted flags or route differ {cold}')
                require(trace == cold, f'unexpected warm or CD traffic {trace}')
                exchange = dict(request=sent, response=reply, peer_queries=len(trace))
                # request() always sets client DO, including on iterative queries.
                actual = decode(exchange, query, i, spec, reply_do=True)
                expected = candidate_reply(row, i, iterative=mode == 'iterative')
                actual.pop('peer_queries')
                if expected['answers'] != row['replies'][i]['answers']:
                    print('Pending RRSIG difference', label, query['phase'], 'original',
                          row['replies'][i]['answers'], 'required Rust', expected['answers'])
                require(same_record(actual, expected), f'{label} got {actual}, expected {expected}')
            bare = struct.pack('!6H', 45001, 0x100, 1, 0, 0, 0) + question(spec)
            client.send(bare)
            plain = client.recv(4096)
            require(plain[:2] == bare[:2] and not sections(plain)[2] and not plain[3] & 32
                    and plain[3] & 15 == row['replies'][1]['rcode'] and observations(root) == cold,
                    f'wrong no-EDNS response {label}')
            print('Paired daemon', label, 'native', native, 'checked cold/warm/CD/checked, requests',
                  len(cold), 'original', len(row['peer']))


if __name__ == '__main__':
    failures = []
    for check in (matrix, signed_stale, lambda: signed_stale('signed-stale-retry', False),
                  lambda: signed_stale('signed-stale-aaaa', False), extended):
        try:
            with recursive_observer():
                check()
        except (ValueError, OSError) as exc:
            failures.append(exc)
            print(check.__name__, exc)
    if failures:
        raise failures[0]
