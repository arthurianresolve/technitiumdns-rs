"""Reconcile S05 admission decisions against client, peer and live pool observations."""

import json
import struct
from collections import Counter

from background_cases import CONTROL, NAMES, NEW, OLD, ROOT, profiles, sha, sources
from compare_policy_lists import require
from compare_resolver_sharing import question
from compare_resolver_stale import state
from compare_resolver_validation import same_record
from denial_replay import pinned
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source
from stale_ttl_cases import EVENTS, REFERENCE, original
from verify_stale_ttl import BUILDS, BUILDS_SHA


CAPTURE = 'c76eb2080affe8adfd66aff51d0dd3a2c2fd3687'
ARCHIVE = ROOT / 'evidence/s05/background-87ce2fb2/report.json.gz'
ARCHIVE_SHA = '3daea74c9138c998cbc70278b1bf3f3415aef4f32cb0c7022b90585e2d364d74'
PRE_RELOAD = ROOT / 'evidence/s05/background-502ece5a/report.json.gz'
PRE_RELOAD_SHA = '0f98f6f99782236593def1b85baf89b1ff5b68b4f70ccdf16ca13646acbec3d8'
PRE_ACCOUNTING = ROOT / 'evidence/s05/background-c1ee97d7/report.json.gz'
PRE_ACCOUNTING_SHA = 'de74f1699f23b68ef96de0260932b1aaeec27b32b65a506b126337cd2b484b26'
PRE_DOH_BODY = ROOT / 'evidence/s05/background-bc8be5d9/report.json.gz'
PRE_DOH_BODY_SHA = 'b941d6bd04d2ca9bf9fb6e609194d88bcd021f1ac659ff1a326fa40eb472d0b4'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/background-6e772bdb/report.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'fa644d9e64b65ce3d5a70fe71f105fb135661d43e31e46a898b6bb6e1f6ef966'
PRE_PERSISTENCE = ROOT / 'evidence/s05/background-97b09ef5/report.json.gz'
PRE_PERSISTENCE_SHA = 'ad8f91bba55208d8ecfc91cdda2ba213f0b57b6bb876acbf2859482b3c62a3f8'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/background-83de0832/report.json.gz'
PRE_NATIVE_QUIC_SHA = '204b2be2c88cdb66eb0b1669364c220e23b7c876745009ca380181ec488feec0'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/background-b142287c/report.json.gz'
PRE_INDEXED_CACHE_SHA = '3bc609463e27dd294fee0ab460aa3336aba9d897c7052dfb75a3ac41b1a7e0bd'
REPORT = ROOT / 'evidence/s05/background-c76eb208/report.json.gz'
REPORT_SHA = 'c0b17c99ac0aa4f37ed32747b503269d6f5741f03f2fc5c63956a37c1a596a5c'
DRIVER_SHA = 'f73271daae4c9007dd0984fb5e3de08a7210491f41e296b7879577e2a1d05e65'
MS = 10**6


def authority(ident):
    header = struct.pack('!6H', ident, 0x8580, 1, 1, 0, 1)
    answer = struct.pack('!HHHIH4B', 0xc00c, 1, 1, 60, 4, 192, 0, 2, 77)
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0, 0)
    return sha(header + question(dict(name=CONTROL)) + answer + opt)


class Trace:
    """Expect policy outcomes independently of the daemon's event counters."""

    def __init__(self, row):
        self.events = row['events']
        self.profile = row['profile']
        self.reference = self.profile['mode'] == 'original'
        self.index = self.time = 0
        self.clients = {}
        self.counts = dict.fromkeys(EVENTS, 0)
        self.peers = set()
        self.cached = set()

    def expect(self, action, key, value=None):
        require(self.index < len(self.events), f'missing {action} {key}')
        timestamp, *event = self.events[self.index]
        require(type(timestamp) is int and timestamp > self.time, 'invalid event clock')
        require(same_record(event, [action, key, value]), f'unexpected event at {self.index}, need {action} {key}')
        self.time = timestamp
        self.index += 1

    def request(self, key, name, event=None, tcp=False):
        ident = 32000 + self.index
        self.expect('tcp' if tcp else 'udp', key, name)
        self.clients[key] = (name, ident, self.time)
        if name != CONTROL:
            self.counts['requests'] += 1
        if event:
            self.counts[event] += 1
            if event in ('worker_queue_full', 'waiter_limit'):
                self.counts['cache_misses'] += 1

    def reply(self, key, address=NEW, ttl=60, *, hit=False, stale=False, waited=False):
        name, ident, start = self.clients.pop(key)
        expected = state('positive', ttl, address, 0)
        if stale:
            expected['ede'] = [dict(code=3, text=name + ' A IN')]
            self.counts['stale_responses'] += 1
        self.expect('reply', key, dict(id=ident, **expected))
        self.counts['cache_hits' if hit else 'cache_misses'] += 1
        elapsed = self.time - start
        require(elapsed < 2800 * MS, 'client deadline exceeded')
        if stale:
            require((elapsed >= 145 * MS) == waited, 'refresh wait or immediate fallback differs')

    def control(self):
        self.request('local', CONTROL)
        _, ident, _ = self.clients.pop('local')
        self.expect('reply', 'local', authority(ident))

    def peer(self, name):
        self.expect('peer', name, dict(do=not self.reference))
        self.peers.add(name)
        self.counts['upstream_exchange_attempts'] += 1

    def publish(self, name, address=NEW, ttl=60):
        self.expect('release', name, [address, ttl])
        self.peers.remove(name)
        self.cached.add(name)

    def prime(self, name, ttl):
        key = 'prime-' + name
        self.request(key, NAMES[name], 'foreground_started')
        self.peer(name)
        self.publish(name, OLD, ttl)
        self.reply(key, OLD, ttl)

    def silence(self, duration=50):
        keys = list(self.clients)
        self.expect('quiet', keys)
        begin = self.time
        self.expect('silent', keys)
        require(self.time - begin >= duration * MS, 'short observation window')

    def snapshot(self, key, queued=0, waiters=0):
        flights = len(self.peers) + queued
        if self.reference:
            self.expect('state', key, dict(flights=flights, queued=queued))
            return
        limits = self.profile['limits']
        workers = limits['workers']
        prefetch = int('prefetch' in self.peers)
        refresh = int('refresh' in self.peers)
        expected = dict(counts=self.counts, ingress_slots_per_peer=64 if self.profile.get('burst') == 32 else 16,
                        quiescent=not flights, worker_limit=workers, workers_in_use=len(self.peers),
                        foreground_queue_allowance=limits['queue'], worker_acquisition_waiters=queued,
                        flights=flights, waiter_limit=limits['waiters'], waiters_in_use=waiters,
                        background_limit=workers - limits.get('foreground_reserved', 0),
                        background_in_use=prefetch + refresh, prefetch_limit=limits.get('prefetch_workers', workers),
                        prefetch_in_use=prefetch, refresh_limit=limits.get('refresh_workers', workers),
                        refresh_in_use=refresh, cache_entries=len(self.cached), failure_entries=0,
                        validation_reuse_entries=0)
        self.expect('state', key, expected)

    def finish(self):
        self.silence()
        self.snapshot('final')
        require(self.index == len(self.events) and not self.peers, 'unaccounted background work')
        require(self.counts['requests'] == self.counts['cache_hits'] + self.counts['cache_misses'],
                'unaccounted client work')


def check_single(t):
    name, mode = t.profile['kind'], t.profile['mode']
    admitted = mode in ('original', 'default')
    stale = name == 'refresh'
    reason = name + '_started' if admitted else 'background_limit' if mode == 'reserved' else name + '_limit'
    t.prime(name, 1 if stale else 20)
    prime = t.time
    t.request('trigger', NAMES[name], reason)
    if stale:
        require(1000 * MS <= t.time - prime < 30000 * MS, 'outside stale interval')
    if admitted:
        t.peer(name)
    t.reply('trigger', OLD, 7 if stale else 20, hit=not stale, stale=stale, waited=admitted)
    t.request('miss', NAMES['interactive'], 'foreground_started')
    if not admitted:
        t.peer('interactive')
    t.snapshot('busy', queued=int(admitted), waiters=1)
    t.control()
    t.silence(100)
    if admitted:
        t.publish(name)
        t.peer('interactive')
    t.publish('interactive')
    t.reply('miss')
    t.snapshot('drained')
    t.request('warm', NAMES['interactive'])
    t.reply('warm', hit=True)
    t.request('retained', NAMES[name], None if admitted else reason)
    if admitted:
        t.reply('retained', hit=True)
    else:
        t.reply('retained', OLD, 7 if stale else 20, hit=not stale, stale=stale)
    t.finish()


def check_mixed(t):
    batch = t.profile['burst']
    aggregate = t.profile['mode'] == 'aggregate'
    t.prime('refresh', 1)
    t.prime('expired', 1)
    prime = t.time
    t.prime('prefetch', 20)
    t.prime('spare', 20)
    require(1000 * MS <= t.time - prime < 30000 * MS, 'mixed stale interval differs')
    t.request('prefetch', NAMES['prefetch'], 'prefetch_started')
    t.peer('prefetch')
    t.reply('prefetch', OLD, 20, hit=True)
    t.request('refresh', NAMES['refresh'], 'refresh_started')
    t.peer('refresh')
    t.reply('refresh', OLD, 7, stale=True, waited=True)
    t.request('spare', NAMES['spare'], 'background_limit' if aggregate else 'prefetch_limit')
    t.reply('spare', OLD, 20, hit=True)
    t.request('expired', NAMES['expired'], 'background_limit' if aggregate else 'refresh_limit')
    t.reply('expired', OLD, 7, stale=True)
    t.snapshot('background')

    t.request('lead', NAMES['interactive'], 'foreground_started')
    t.peer('interactive')
    t.request('joined', NAMES['interactive'], 'shared_lookups', tcp=True)
    t.request('queued', NAMES['queued'], 'foreground_started')
    t.snapshot('capacity', queued=1, waiters=3)
    for i in range(32):
        t.request(f'drop-{i}', f'drop-{i}.capacity.example.com', 'worker_queue_full')
        if (i + 1) % batch == 0:
            t.snapshot(f'queue-{i + 1}', queued=1, waiters=3)
    t.request('stale-join', NAMES['refresh'], 'shared_lookups')
    t.reply('stale-join', OLD, 7, stale=True, waited=True)
    t.snapshot('stale-returned', queued=1, waiters=3)
    t.request('second', NAMES['interactive'], 'shared_lookups')
    t.snapshot('joined-full', queued=1, waiters=4)
    for i in range(16):
        t.request(f'excess-{i}', NAMES['interactive'], 'waiter_limit')
        if (i + 1) % batch == 0 or i == 15:
            t.snapshot(f'waiters-{i + 1}', queued=1, waiters=4)
    t.control()
    t.silence()
    t.publish('interactive')
    for key in ('lead', 'joined', 'second'):
        t.reply(key)
    t.peer('queued')
    t.publish('queued')
    t.reply('queued')
    t.snapshot('progress')
    t.request('retry', NAMES['drop-0'], 'foreground_started')
    t.peer('drop-0')
    t.publish('drop-0')
    t.reply('retry')
    t.silence()
    t.publish('refresh')
    t.publish('prefetch')
    t.snapshot('drained')
    for name in ('refresh', 'prefetch', 'interactive', 'queued'):
        t.request('warm-' + name, NAMES[name])
        t.reply('warm-' + name, hit=True)
    t.finish()


def validate(record, *, require_current=True):
    require(same_record(record['schema'], 1) and record['source_commit'] == CAPTURE, 'wrong background producer')
    runtime = record['runtime_source']
    qualify_runtime_source(runtime, ROOT, CAPTURE, require_current=require_current)
    require(record['sources'] == sources(CAPTURE, require_current), 'background source binding differs')
    builds = pinned(BUILDS, BUILDS_SHA)
    for build in builds:
        qualify_runtime_source(build['runtime_source'], ROOT, build['source_commit'],
                               require_current=require_current)
    stock = {run['binary_sha256'] for build in builds for run in build['runs'] if run['variant'] == 'stock'}
    require(len(stock) == 1 and all(same_runtime_source(ROOT, build['source_commit'], CAPTURE) for build in builds)
            and record['binaries'] == dict(stock=stock.pop(), driver=DRIVER_SHA), 'background build differs')
    original()
    provenance = json.loads((ROOT / REFERENCE).read_bytes())['provenance']
    cases = list(profiles())
    rows = record['rows']
    require(len(rows) == 2 * len(cases) == 24, 'incomplete background profiles')
    pids = set()
    totals = Counter()
    for profile, row in zip(cases + cases[::-1], rows, strict=True):
        pid = row['identity']['pid']
        identity = dict(pid=pid)
        if profile['mode'] == 'original':
            identity.update(runtime=provenance['runtime'], assemblies=provenance['assemblies'],
                            workers=1, queue=50, trigger=20, wait=150, stale_ttl=7)
        require(type(pid) is int and pid > 0 and pid not in pids and same_record(row['identity'], identity)
                and same_record(row['profile'], profile) and same_record(row['exit_code'], 0),
                'background process, original settings or limits differ')
        pids.add(pid)
        trace = Trace(row)
        if profile['kind'] == 'mixed':
            check_mixed(trace)
        else:
            check_single(trace)
        totals.update(e[1] for e in row['events'])
    return dict(processes=len(pids), clients=totals['udp'] + totals['tcp'], replies=totals['reply'],
                peers=totals['peer'], snapshots=totals['state'])


def verify(*, require_current=True):
    pinned(ARCHIVE, ARCHIVE_SHA)
    pinned(PRE_RELOAD, PRE_RELOAD_SHA)
    pinned(PRE_ACCOUNTING, PRE_ACCOUNTING_SHA)
    pinned(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA)
    pinned(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA)
    pinned(PRE_PERSISTENCE, PRE_PERSISTENCE_SHA)
    pinned(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA)
    pinned(PRE_DOH_BODY, PRE_DOH_BODY_SHA)
    return validate(pinned(REPORT, REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(verify())
