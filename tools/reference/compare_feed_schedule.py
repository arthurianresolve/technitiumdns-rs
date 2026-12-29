"""Independent expectations for real feed schedules and aggregate-clock recovery.

Original membership is an API/Core observation. Rust membership is inferred
from controlled DNS replies. Neither observer establishes whole-wire parity.
"""

from datetime import datetime
import hashlib
import re

from compare_policy_lists import require

OLD = 'Mon, 14 Dec 2026 10:00:00 GMT'
NEW = 'Mon, 14 Dec 2026 11:00:00 GMT'
ZERO_CLOCK = '0001-01-01T00:00:00.0000000'
ASSEMBLIES = {
    'DnsServerCore, Version=15.6.2.0, Culture=neutral, PublicKeyToken=null':
        '7ad006125926ecd437bc4c6ba7ba1be5b9a293b22c0d75553c8c198198d31178',
    'TechnitiumLibrary.Net, Version=15.2.1.0, Culture=neutral, PublicKeyToken=null':
        '222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f',
    'DnsServerCore.ApplicationCommon, Version=10.2.0.0, Culture=neutral, PublicKeyToken=null':
        '414ec1cae26154f247bed39a20f11eb3f492a67f0f7573de0687994ee87b45bc',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def original_cache(marker):
    return {name: dict(sha256=sha(f'{label}.lab.example.com\n'.encode()),
                       modified=NEW if name == 'subject' and marker == 'current' else OLD)
            for name, label in [('subject', marker), ('canary', 'canary')]}


def integer(value):
    return type(value) is int and value >= 0


def identity(run, mode, seen):
    require(type(run['schema']) is int and run['schema'] == 1
            and run['case'] == 'S04-LISTS-001' and run['mode'] == mode,
            'feed schedule identity differs')
    require(run['namespace'] != run['outer_namespace']
            and all(isinstance(run[key], str) and re.fullmatch(r'net:\[\d+\]', run[key])
                    for key in ('namespace', 'outer_namespace')), 'feed schedule isolation differs')
    require(len(run['processes']) == 2, 'feed schedule restart process missing')
    for process in run['processes']:
        if mode == 'rust-periodic':
            pid = process
        else:
            pid = process['pid']
            assemblies = process['assemblies']
            require(len(assemblies) == len(ASSEMBLIES)
                    and {row['identity']: row['sha256'] for row in assemblies} == ASSEMBLIES
                    and process['runtime'] == '10.0.16' and process['culture'] == 'en-US',
                    'feed schedule reference assembly differs')
        require(integer(pid) and pid > 0 and pid not in seen, 'feed schedule process reused')
        seen.add(pid)


def elapsed(steps):
    times = [step['elapsed_ms'] for step in steps]
    require(all(integer(value) for value in times)
            and times == sorted(times), 'feed schedule monotonic observations differ')


def utc(value):
    require(isinstance(value, str) and value.endswith('Z'), 'feed schedule UTC clock missing')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def original_step(step, command, marker, *, zero=False):
    require(step['command'] == command and step['role'] == 'block'
            and step['automatic_refresh_enabled'] is step['global_blocking_enabled']
            is step['canary_configured'] is True, 'feed schedule command or enabled control differs')
    require(step['allowed'] == []
            and step['blocked'] == ([marker, 'canary'] if marker else []),
            'feed schedule original membership differs')
    require(step['cache'] == (original_cache(marker) if marker else {}),
            'feed schedule original cache or validator differs')
    if zero:
        require(step['last_updated_on_utc'] == ZERO_CLOCK, 'feed schedule aggregate clock reset differs')
    else:
        age = (utc(step['utc_now']) - utc(step['last_updated_on_utc'])).total_seconds()
        require(0 <= age <= 3800, 'feed schedule aggregate clock outside observation window')


def original_times(steps):
    elapsed(steps)
    first = steps[0]
    for step in steps:
        wall_ms = (utc(step['utc_now']) - utc(first['utc_now'])).total_seconds() * 1000
        require(abs(wall_ms - (step['elapsed_ms'] - first['elapsed_ms'])) <= 100,
                'feed schedule UTC and monotonic elapsed disagree')


def peers(run, subject, canary):
    requests = run['peer_requests']
    require(all(row['source'] in ('subject', 'canary') for row in requests),
            'feed schedule unknown HTTP source')
    for name, expected in [('subject', subject), ('canary', canary)]:
        require([row['validators'] for row in requests if row['source'] == name] == expected,
                'feed schedule per-source HTTP sequence differs')


def hour(run):
    # Publication is polled for at most five seconds after timer activation.
    # The configured interval must still be a full hour; short preflights fail.
    require(integer(run['periodic_wait_ms']) and 3_595_000 <= run['periodic_wait_ms'] <= 3_800_000,
            'feed schedule real elapsed hour missing')


def original_periodic(run, seen):
    identity(run, 'elapsed-hour', seen)
    require(type(run['interval_hours']) is int and run['interval_hours'] == 1,
            'feed schedule original interval differs')
    hour(run)
    steps = run['steps']
    require(66 <= len(steps) <= 70, 'feed schedule original hourly readbacks missing')
    original_times(steps)
    original_step(steps[0], 'block', None, zero=True)
    original_step(steps[1], 'finish', 'old')
    original_step(steps[2], 'checkpoint', 'old')
    waiting = steps[3:-4]
    require(59 <= len(waiting) <= 63, 'feed schedule waiting snapshots missing')
    for step in waiting:
        original_step(step, 'snapshot', 'old')
        require(step['last_updated_on_utc'] == steps[1]['last_updated_on_utc'],
                'feed schedule waiting advanced aggregate clock')
    require(abs(waiting[-1]['elapsed_ms'] - steps[2]['elapsed_ms'] - run['periodic_wait_ms']) <= 100,
            'feed schedule original wait binding differs')
    cadence = [steps[2], *waiting]
    require(all(0 <= b['elapsed_ms'] - a['elapsed_ms'] <= 65_000
                for a, b in zip(cadence, cadence[1:])), 'feed schedule hourly snapshot gap')
    published, restarted, manual, finished = steps[-4:]
    original_step(published, 'finish', 'current')
    require(utc(published['last_updated_on_utc']) > utc(steps[1]['last_updated_on_utc']),
            'feed schedule periodic publication clock did not advance')
    original_step(restarted, 'settled', 'current', zero=True)
    original_step(manual, 'refresh', 'current', zero=True)
    original_step(finished, 'finish', 'current')
    require(utc(finished['last_updated_on_utc']) > utc(published['last_updated_on_utc']),
            'feed schedule manual 304 clock did not advance')
    peers(run, [[], [OLD], [NEW]], [[], [OLD], [OLD]])
    return len(waiting)


def original_warm(run, seen):
    identity(run, 'automatic-warm-restart', seen)
    require(type(run['interval_hours']) is int and run['interval_hours'] == 1,
            'feed schedule warm interval differs')
    require(integer(run['restart_wait_ms']) and 3500 <= run['restart_wait_ms'] <= 12000,
            'feed schedule automatic warm startup timer differs')
    steps = run['steps']
    require(len(steps) == 5, 'feed schedule automatic warm readbacks differ')
    original_times(steps)
    for step, command, marker, zero in zip(steps,
            ['block', 'finish', 'settled', 'snapshot', 'finish'],
            [None, 'current', 'current', 'current', 'current'], [True, False, True, True, False]):
        original_step(step, command, marker, zero=zero)
    require(abs(steps[3]['elapsed_ms'] - steps[2]['elapsed_ms'] - run['restart_wait_ms']) <= 100,
            'feed schedule warm wait binding differs')
    require(utc(steps[-1]['last_updated_on_utc']) > utc(steps[1]['last_updated_on_utc']),
            'feed schedule automatic warm 304 clock did not advance')
    peers(run, [[], [NEW]], [[], [OLD]])


def rust_replies(blocked):
    # This blocking-only daemon has no recursive upstream. Policy NXDOMAIN
    # carries its synthetic SOA; an unblocked question is REFUSED, with RA=0.
    return {name: dict(rcode='NXDOMAIN' if name in blocked else 'REFUSED',
                          flags=0x8103 if name in blocked else 0x8105,
                          authority_count=int(name in blocked))
               for name in ('old', 'current', 'canary')}


def rust_cache_shape(values):
    require(set(values) <= {'subject', 'canary'}
            and all(isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest)
                    for digest in values.values()), 'feed schedule Rust cache digest missing')


def rust_step(step, marker, accepted_cache):
    require(step['replies'] == rust_replies({marker, 'canary'}),
            'feed schedule Rust DNS membership differs')
    require(step['cache'] == accepted_cache
            and step['transient_files'] == [], 'feed schedule Rust accepted cache differs')


def publication_poll(step, old_cache, current_cache, *, initial):
    require(step['phase'] == 'publication-poll', 'feed schedule unknown publication phase')
    rust_cache_shape(step['cache'])
    for name in ('old', 'current', 'canary'):
        # These are sequential DNS probes, not a simultaneous generation snapshot.
        options = [rust_replies(set())[name], rust_replies({'old', 'canary'})[name]] if initial else [
            rust_replies({'old', 'canary'})[name], rust_replies({'current', 'canary'})[name]]
        require(step['replies'][name] in options, 'feed schedule transitional DNS differs')
    for name, digest in step['cache'].items():
        require(digest in (old_cache[name], current_cache[name]),
                'feed schedule transitional cache differs')
    for transient in step['transient_files']:
        require(re.fullmatch(r'\.feed-[0-9]+-[0-9]+\.pending', transient['name'])
                and (transient.get('state') == 'renamed-during-observation'
                     or isinstance(transient.get('sha256'), str)
                     and re.fullmatch(r'[0-9a-f]{64}', transient['sha256'])),
                'feed schedule transient cache identity differs')


def rust_periodic(run, seen):
    identity(run, 'rust-periodic', seen)
    require(type(run['interval_seconds']) is int and run['interval_seconds'] == 3600,
            'feed schedule Rust full-hour interval missing')
    hour(run)
    steps = run['steps']
    require(len(steps) >= 63, 'feed schedule Rust hourly readbacks missing')
    elapsed(steps)
    phases = [step['phase'] for step in steps]
    require(phases[-2:] == ['restart', 'restart-quiet'] and phases.count('published-old') == 1
            and phases.count('held-periodic') == phases.count('published-current') == 1,
            'feed schedule Rust publication or restart phases differ')
    primed = phases.index('published-old')
    held = phases.index('held-periodic')
    published = phases.index('published-current')
    require(held - primed >= 59 and held < published == len(steps) - 3
            and all(phase == 'waiting' for phase in phases[primed+1:held]),
            'feed schedule Rust waiting phases differ')
    old_cache, current_cache = steps[primed]['cache'], steps[published]['cache']
    for value in (old_cache, current_cache):
        rust_cache_shape(value)
        require(set(value) == {'subject', 'canary'}, 'feed schedule Rust cache source missing')
    require(old_cache['subject'] != current_cache['subject']
            and old_cache['canary'] == current_cache['canary'],
            'feed schedule Rust cache transition differs')
    for step in steps[:primed]:
        publication_poll(step, old_cache, old_cache, initial=True)
    for step in steps[primed:held+1]:
        rust_step(step, 'old', old_cache)
    for step in steps[held+1:published]:
        publication_poll(step, old_cache, current_cache, initial=False)
    for step in steps[published:]:
        rust_step(step, 'current', current_cache)
    require(steps[primed]['elapsed_ms'] - steps[0]['elapsed_ms'] <= 5000
            and steps[published]['elapsed_ms'] - steps[held]['elapsed_ms'] <= 5000,
            'feed schedule publication observation exceeded deadline')
    require(abs(steps[held]['elapsed_ms'] - steps[primed]['elapsed_ms'] - run['periodic_wait_ms']) <= 100,
            'feed schedule Rust wait binding differs')
    require(6000 <= steps[-1]['elapsed_ms'] - steps[-2]['elapsed_ms'] <= 10_000,
            'feed schedule Rust warm silence observation missing')
    require(all(0 <= b['elapsed_ms'] - a['elapsed_ms'] <= 65_000
                for a, b in zip(steps[primed:held], steps[primed+1:held+1])),
            'feed schedule Rust snapshot gap')
    # The complete historical trace includes an extra canary 304. Its exact
    # restart boundary was not counted by this first collector. Keep it visible.
    peers(run, [[], [OLD]], [[], [OLD], [OLD]])
    return held - primed - 1


def compare(original_runs, warm_runs, rust_runs):
    require(len(original_runs) == len(warm_runs) == len(rust_runs) == 2,
            'feed schedule two independent repeats missing')
    seen = set()
    snapshots = sum(original_periodic(run, seen) for run in original_runs)
    for run in warm_runs:
        original_warm(run, seen)
    rust_snapshots = sum(rust_periodic(run, seen) for run in rust_runs)
    return dict(case='S04-LISTS-001/feed-schedule', original_processes=8, rust_processes=4,
                original_periodic_wait_ms=[r['periodic_wait_ms'] for r in original_runs],
                rust_periodic_wait_ms=[r['periodic_wait_ms'] for r in rust_runs],
                original_warm_wait_ms=[r['restart_wait_ms'] for r in warm_runs],
                original_waiting_snapshots=snapshots, rust_waiting_snapshots=rust_snapshots,
                publication_and_cache='old retained while waiting; current published and restored',
                original_clock='Core aggregate resets on warm restart; automatic 304 advances it',
                restart_http_difference='Original startup timer fetches subject with NEW; Rust has no extra subject request but one extra canary 304 per hourly trace',
                restart_observer_gap='Hourly collector counted quiet HTTP only after readiness; exact extra-canary phase needs separate observer controls',
                whole_wire_parity='not compared; original API/Core and Rust DNS observers differ',
                cache_comparison='Original exact body/validator; Rust serialized file digests stay stable while held and across restart; formats differ',
                per_feed_internal_clock='unobserved', independent_review='pending')


def phase_controls(runs):
    require(len(runs) == 2, 'feed restart phase-control repeats missing')
    seen = set()
    for run in runs:
        identity(run, 'rust-periodic', seen)
        require(type(run['interval_seconds']) is int and run['interval_seconds'] == 5,
                'feed restart control must stay separate from elapsed-hour evidence')
        require(run['restart_peer_counts'] == dict(before_start=4, ready=5, after_observation=5),
                'feed restart startup request was hidden by readiness baseline')
        elapsed(run['steps'])
        counts = [step['peer_request_count'] for step in run['steps']]
        require(all(integer(value) and value <= 5 for value in counts)
                and counts == sorted(counts), 'feed restart phase request counts differ')
        phases = [step['phase'] for step in run['steps']]
        published = phases.index('published-current')
        require(phases[-2:] == ['restart', 'restart-quiet']
                and counts[published] == 4 and counts[-2:] == [5, 5],
                'feed restart boundary counts differ')
        for step in run['steps'][published:]:
            rust_step(step, 'current', run['steps'][published]['cache'])
        peers(run, [[], [OLD]], [[], [OLD], [OLD]])
        require(run['peer_requests'][4] == dict(source='canary', validators=[OLD]),
                'feed restart extra request is not the unchanged canary')
    return dict(control_processes=4, interval_seconds=5, elapsed_hour_credit=False,
                startup_extra_request='canary with OLD; after-readiness observation adds zero requests',
                historical_hourly_boundary='not retroactively measured; separate short reproductions only')
