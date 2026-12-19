"""Validate publication events independently of the client packet assertions."""
from collections import defaultdict
from copy import deepcopy
from ipaddress import ip_network
import json
from pathlib import Path
import sys


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify(rows):
    groups = defaultdict(list)
    for row in rows:
        require(row['flight'] is False, 'completed worker retained')
        require(row['outbound'] == row['source'], 'source changed')
        groups[row['name'].rstrip('.')].append(row)
    require(len(rows) == 70 and len(groups) == 22, 'missing publication')
    route = rows[0]['route']
    generation = rows[0]['generation']
    alternate = rows[1]['route']
    require(route != alternate, 'views collapsed')

    def check(row, bits, entries, *, other=False, failed=False, exact=True):
        expected = []
        for network, ttl, fresh, retry in entries:
            expected.append(dict(network=network, ttl=ttl, stale_until_secs=ttl+120,
                                 validating=False, retry=retry, fresh=fresh))
        expected.sort(key=lambda e: e['network'])
        require(row['generation'] == generation and row['route'] == (alternate if other else route)
                and row['source'] == bits and row['failure'] is failed
                and row['exact'] is exact and row['entries'] == expected,
                f'wrong published state {row}, expected entries {expected}')

    for bits, wide, a, b, c in [
        (24, 16, '198.51.100.0', '198.51.101.0', '198.51.102.0'),
        (56, 32, '2001:db8:1::', '2001:db8:2::', '2001:db8:3::'),
    ]:
        def net(addr, prefix):
            return str(ip_network(f'{addr}/{prefix}', strict=False))

        def recovered(addr):
            return (net(addr, bits), 60, True, False)

        for index, scope in enumerate([0, 0, wide, bits]):
            series = groups.pop(f'timer-{bits}-{index}.example')
            network = net(a, scope)
            check(series[0], bits, [(network, 1, True, False)])
            check(series[1], bits, [(network, 60, True, False)], other=True)
            if scope == bits:
                require(len(series) == 3, 'extra exact refresh')
                check(series[2], bits, [recovered(a)])
            else:
                require(len(series) == 5, 'wrong covered refresh count')
                old = (network, 1, False, False)
                check(series[2], bits, [old, recovered(b)])
                check(series[3], bits, [old, recovered(b), recovered(c)])
                check(series[4], bits, [recovered(a), recovered(b), recovered(c)])
        first, second = groups.pop(f'exact-{bits}.example')
        special = (net(a, bits-1), 60, True, False)
        check(first, bits-1, [special])
        check(second, bits, [special, recovered(a)])
        for exact in [False, True]:
            network = net(a, bits if exact else wide)
            for delay in [0, 2, 16]:
                series = groups.pop(f'failure-{bits}-{int(exact)}-{delay}.example')
                check(series[0], bits, [(network, 1, True, False)])
                check(series[1], bits, [(network, 1, False, exact)], failed=not exact, exact=exact)
                if delay < (15 if exact else 1):
                    require(len(series) == 2, 'suppressed read published')
                else:
                    require(len(series) == 3, 'missing recovery')
                    entries = [recovered(a)] if exact else [(network, 1, False, False), recovered(b)]
                    check(series[2], bits, entries)
    require(not groups, 'unexpected name')


def read(path):
    return [json.loads(line.split('synthetic-cache ', 1)[1]) for line in Path(path).read_text().splitlines()
            if line.startswith('synthetic-cache ')]


if __name__ == '__main__':
    first, second = map(read, sys.argv[1:])
    verify(first)
    verify(second)
    require(first == second, 'observer runs differ')
    for field in ('flight', 'failure', 'route', 'generation', 'source', 'exact', 'entries'):
        altered = deepcopy(first)
        altered[3][field] = None
        try:
            verify(altered)
        except ValueError:
            continue
        raise ValueError(f'accepted altered {field}')
    print('Q027/Q043 matched 70 publications twice and rejected seven mutations')
