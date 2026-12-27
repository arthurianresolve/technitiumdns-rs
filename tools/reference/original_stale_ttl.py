"""Independent original-server expectations for zero stale TTL and range controls."""

from compare_policy_lists import require
from compare_resolver_stale import cache_state, check_record, packets, state


PROFILES = ((0, 10), (7, 10), (7, 15), (300, 10), (301, 10), (86400, 10), (86401, 10))
REJECTION = "System.ArgumentOutOfRangeException: Serve stale answer TTL cannot be higher than 5 minutes. Recommended value is 30 seconds. (Parameter 'ServeStaleAnswerTtl')"


def settings(spec, ttl, retry):
    current = dict(spec, stale_answer_ttl=ttl, expiry_reset_ttl=retry)
    if ttl == 0:
        # Keep the peer held past the configured wait, even when no stale entry is selectable.
        current['scenarios'] = [dict(s, release='after_wait' if s['release'] == 'after_stale' else s['release'])
                                for s in spec['scenarios'] if s['name'] in
                                ('late_positive', 'early_servfail', 'late_nxdomain', 'late_nodata')]
    return current


def zero_expected(spec):
    result = []
    for index, case in enumerate(spec['scenarios']):
        ident = spec['first_id'] + index * 3
        failed = case['refresh'] == 'servfail'
        prime = state(case['prime'], spec['prime_ttl'], spec['old_address'], 1)
        fresh = state(case['refresh'], spec['refresh_ttl'], spec['new_address'], 2)
        peer = [dict(item, source='127.0.0.1') for item in (prime, fresh)]
        if failed:
            question = spec['name'] + '. A IN'
            fresh['ede'] = [dict(code=22, text='127.0.0.1:PORT returned RCODE=ServerFailure for ' + question),
                            dict(code=13, text=question)]
        result.append(dict(case=case['case'], scenario=case['name'], prime=dict(prime, id=ident),
                           primed=cache_state(prime, spec['prime_ttl']), expired=None, before=None,
                           first=dict(fresh, id=ident + 1), next=dict(fresh, id=ident + 2),
                           published=cache_state(fresh, spec['refresh_ttl']), peer=peer,
                           reply_before_release=False, wait_outcome='early' if failed else 'elapsed',
                           next_peer_queries=0))
    return result


def zero_trials(rows, spec):
    for index, row in enumerate(rows):
        ident = spec['first_id'] + index * 3
        elapsed = row['first']['elapsed_ms']
        require(type(elapsed) is int and 0 <= elapsed < spec['client_timeout_ms'], 'invalid stale wait')
        row['wait_outcome'] = 'elapsed' if elapsed >= spec['refresh_wait_ms'] - 5 else 'early'
        port = row.pop('peer_port')
        require(type(port) is int and 0 < port <= 65535, 'missing original peer port')
        for offset, phase in enumerate(('prime', 'first', 'next')):
            reply = packets(row[phase], ident + offset, spec)
            for error in reply['ede']:
                if error['code'] == 22:
                    endpoint = f'127.0.0.1:{port} '
                    require(error['text'].startswith(endpoint), 'original EDE names a different peer')
                    error['text'] = '127.0.0.1:PORT ' + error['text'][len(endpoint):]
            row[phase] = reply
        row['peer'] = [dict(packets(q, None, spec), source=q['source']) for q in row['peer']]
    check_record(rows, zero_expected(spec), 'zero TTL original replies, peer or cache state')
    return rows
