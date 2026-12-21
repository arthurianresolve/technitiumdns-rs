"""S05-STALE-002: check both deadlines following an NS-only refresh."""

import hashlib
import json
from pathlib import Path
import struct
import sys
import time

from compare_policy_lists import require
from compare_resolver_stale import check_record
from replay_native_stale_referral import (
    channel, daemon, original, receive, receive_peer, release_original_peer,
    require_isolated_namespace, send, wire_packets,
)
from observe_stale_referral_cache import snapshots, verify_publication_counts, verify_record, verify_rows
from replay_resolver_service import quiet


PHASES = ('prime', 'referral', 'backoff', 'recovery', 'warm')


def check_reply(spec, phase, ident, reply, expected_address, stale):
    ttl = reply.get('ttl')
    lo, hi = ((1, spec['expiry_reset_ttl']) if stale else
              (spec['prime_ttl'], spec['prime_ttl']) if phase == 'prime' else (59, 60))
    expected = dict(id=ident, rcode=0, flags=0x8180, answer_count=1, authority_count=0,
                    address=expected_address, ttl=ttl,
                    ede=[dict(code=3, text=spec['name'] + ' A IN')] if stale else [])
    require(type(ttl) is int and lo <= ttl <= hi
            and json.dumps(reply, sort_keys=True) == json.dumps(expected, sort_keys=True),
            f'{phase} recovery reply differs: {reply}')


def check_trials(trials, spec):
    require([row['stale_secs'] for row in trials] == [spec['stale_window'], 3]
            and all(type(row['pid']) is int and row['pid'] > 0 for row in trials)
            and len({row['pid'] for row in trials}) == 2, 'missing recovery trial')
    for row in trials:
        require(type(row['stale_secs']) is int and type(row['retry_secs']) is int,
                'recovery requires integer deadline intervals')
        require(row['case'] == spec['case'] and row['retry_secs'] == spec['expiry_reset_ttl']
                and tuple(item['phase'] for item in row['phases']) == PHASES,
                'recovery schedule differs')
        times = [(item['start_ns'], item['finish_ns']) for item in row['phases']]
        require(all(type(t) is int and t >= 0 for pair in times for t in pair)
                and all(start < finish for start, finish in times)
                and all(previous[1] <= following[0] for previous, following in zip(times, times[1:])),
                'recovery phase timing differs')
        prime, referral, backoff, recovery, _ = times
        second = 1_000_000_000
        stale = (spec['prime_ttl'] + row['stale_secs']) * second
        retry = row['retry_secs'] * second
        # The daemon publishes between the client send and receive. Use the
        # least favorable endpoint so a scheduling pause cannot prove expiry.
        require(prime[1] + spec['prime_ttl'] * second <= referral[0],
                'referral lookup preceded prime expiry')
        require(backoff[1] < min(prime[0] + stale, referral[0] + retry),
                'backoff lookup missed an active deadline')
        if row['stale_secs'] == spec['stale_window']:
            require(referral[1] + retry <= recovery[0] and recovery[1] < prime[0] + stale,
                    'recovery did not isolate retry expiry')
        else:
            require(prime[1] + stale <= recovery[0] and recovery[1] < referral[0] + retry,
                    'recovery did not isolate stale expiry')
        for index, item in enumerate(row['phases']):
            check_reply(spec, item['phase'], spec['first_id'] + index, item['reply'],
                        spec['old_address'] if index < 3 else '192.0.2.9', index in (1, 2))


def trial(spec, stale_window, wait):
    name = spec['name']
    new_address = '192.0.2.9'
    replacement = wire_packets(dict(spec, old_address=new_address, prime_ttl=60))
    phases = []
    processes = []
    with channel() as peer, daemon(
        peer, processes=processes, client_ms=spec['client_timeout_ms'],
        worker_ms=spec['forwarder_timeout_ms'], stale_secs=stale_window,
        stale_wait_ms=spec['refresh_wait_ms'], stale_retry_secs=spec['expiry_reset_ttl'],
    ) as (client, _):
        with Path(f'/proc/{processes[0].pid}/exe').open('rb') as binary:
            binary_sha = hashlib.file_digest(binary, 'sha256').hexdigest()

        origin = time.monotonic_ns()

        def query(phase, expected_address, stale):
            ident = spec['first_id'] + len(phases)
            start_ns = time.monotonic_ns() - origin
            started = time.monotonic()
            packet = send(client, name, ident)
            if phase in ('prime', 'referral'):
                release_original_peer(peer, receive_peer(peer, spec), spec, phase)
            elif phase == 'recovery':
                request, source = receive_peer(peer, spec)
                peer.sendto(replacement['prime'](struct.unpack_from('!H', request)[0]), source)
            reply, _, _ = receive(client, packet, spec, ident, started)
            finish_ns = time.monotonic_ns() - origin
            check_reply(spec, phase, ident, reply, expected_address, stale)
            quiet(peer)
            phases.append(dict(phase=phase, reply=reply, start_ns=start_ns, finish_ns=finish_ns))

        query('prime', spec['old_address'], False)
        time.sleep(spec['prime_ttl'] + 0.1)
        query('referral', spec['old_address'], True)
        query('backoff', spec['old_address'], True)
        time.sleep(wait + 0.2)
        query('recovery', new_address, False)
        query('warm', new_address, False)
    return dict(case=spec['case'], pid=processes[0].pid, daemon_sha256=binary_sha, stale_secs=stale_window,
                retry_secs=spec['expiry_reset_ttl'], phases=phases)


def check_observer(replies, log):
    trials = [json.loads(line) for line in Path(replies).read_text().splitlines()]
    spec, _ = original()
    check_trials(trials, spec)
    check_publications(trials, snapshots(log))


def check_publications(trials, observed):
    require(len(observed) == 6, 'expected three publications per trial')
    for trial in trials:
        rows = [row for row in observed if row['pid'] == trial['pid']]
        require(len(rows) == 3, 'missing or unexpected recovery publication')
        verify_rows(rows[:2])
        fresh = rows[2]
        verify_publication_counts(fresh, 'recovery left extra entries, failures or flights')
        entry = fresh['entries'][0]
        require(entry['fresh'] is True and entry['eligible'] is True
                and type(entry['ttl']) is int and entry['ttl'] == 60
                and entry['retry_set'] is False and entry['retry_active'] is False
                and type(entry['charge']) is int and entry['charge'] == fresh['bytes'] > 0,
                'replacement retained stale retry state')
        # Both peer answers are A records for the same unscoped question.
        # Only the address and TTL change, so the cache reservation is identical.
        check_record(entry, dict(rows[0]['entries'][0], ttl=60), 'replacement cache entry')


def verify_recovery(record, publication, stock_sha):
    spec, _ = original()
    require(record['source_commit'] == publication['source_commit']
            and record['case'] == spec['case'], 'recovery provenance differs')
    require(stock_sha != publication['instrumented_daemon_sha256'], 'stock executable identified as recovery observer')
    for key, digest in [('stock', stock_sha), ('observer', publication['instrumented_daemon_sha256'])]:
        check_trials(record[key], spec)
        require(all(trial['daemon_sha256'] == digest for trial in record[key]),
                'recovery executable differs')
    require(len({t['pid'] for key in ('stock', 'observer') for t in record[key]}) == 4,
            'recovery process identity reused')
    check_publications(record['observer'], record['publications'])
    # Recovery starts with the same prime and referral as the publication-only runs.
    for trial, baseline in zip(record['observer'], publication['runs'], strict=True):
        rows = [row for row in record['publications'] if row['pid'] == trial['pid']]
        expected = [dict(snapshot, pid=trial['pid']) for snapshot in baseline['snapshots']]
        require(rows[:2] == expected, 'recovery differs from the publication observer')


def recovery_record(stock, observer, log, publication_path):
    publication_path = Path(publication_path)
    publication = json.loads(publication_path.read_bytes())
    verify_record(publication, report_dir=publication_path.parent)
    stock_report = publication_path.with_name(publication['reports'][2]['path'])
    stock_sha = json.loads(stock_report.read_bytes())['provenance']['daemon_executable_sha256']
    def read_trials(path):
        return [json.loads(line) for line in Path(path).read_text().splitlines()]
    result = dict(case=publication['case'], source_commit=publication['source_commit'],
                  stock=read_trials(stock), observer=read_trials(observer), publications=snapshots(log))
    verify_recovery(result, publication, stock_sha)
    return result


if __name__ == '__main__':
    if len(sys.argv) == 6 and sys.argv[1] == '--record-recovery':
        print(json.dumps(recovery_record(*sys.argv[2:]), indent=2))
        sys.exit(0)
    if len(sys.argv) == 4 and sys.argv[1] == '--check-observer':
        check_observer(*sys.argv[2:])
        sys.exit(0)
    if len(sys.argv) != 2:
        raise SystemExit('usage: replay_stale_referral_recovery.py TDNSD')
    require_isolated_namespace()
    spec, _ = original()
    # With the long window the retry deadline expires first. With the short
    # window stale eligibility expires while the retry deadline is still live.
    for window in (spec['stale_window'], 3):
        print(json.dumps(trial(spec, window, min(window, spec['expiry_reset_ttl']))), flush=True)
