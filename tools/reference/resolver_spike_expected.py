"""Apply the authenticated insecure-delegation peer-work expectation to the historical candidate baseline."""
import json
from pathlib import Path
import sys


def expected(mode):
    path = Path(__file__).resolve().parents[2] / 'evidence/s05' / f'resolver-spike-{mode}.json'
    report = json.loads(path.read_bytes())
    for trial in report['trials']:
        if trial['scenario'] != 'insecure_delegation':
            continue
        if mode == 'forwarded-validation' and trial['validation']:
            requests = trial['cold_queries']
            key = dict(listener='127.0.0.12:8854', cd=False, ecs=False, do=True,
                       name='example.com.', rd=True, source='127.0.0.22', type=48)
        elif mode == 'validation':
            validated, = (row for row in trial['modes'] if row['validation'])
            requests = validated['cold_requests']
            key = dict(name='example.com.', record_type='DNSKEY', dnssec_ok=True, edns=True)
        else:
            continue
        if requests[-1] != key or requests.count(key) != 2:
            raise ValueError('historical parent DNSKEY request pair differs')
        requests.pop()
    return report


if __name__ == '__main__':
    mode, = sys.argv[1:]
    if mode not in ('forwarded-validation', 'validation'):
        sys.exit('unsupported resolver spike mode')
    print(json.dumps(expected(mode), indent=2))
