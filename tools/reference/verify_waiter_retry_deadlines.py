"""Verify actual retry endpoints, reply ordering and independent caller deadlines."""

import hashlib
import json
import math
import struct

from compare_policy_lists import read_capture, require
from runtime_source import validate_runtime_source
import verify_waiter_deadlines as previous
import waiter_retry_case as case

ARCHIVE_FOLDER = case.ROOT / 'evidence/s05/waiter-retry-deadlines'
ARCHIVE_SHA = '14851831567bf10d3a945fc0c0f187e33493e446608cdd27420043c02e066c8a'
POOL_FOLDER = case.ROOT / 'evidence/s05/waiter-retry-deadlines-pool-refresh'
ARCHIVES = {ARCHIVE_FOLDER: ARCHIVE_SHA, POOL_FOLDER: '0b951d00452edc2a74f05cc74cb06cd1102b92df9880f464e7e5a4937ec2f321'}
ENCRYPTED_FOLDER = case.ROOT / 'evidence/s05/waiter-retry-deadlines-encrypted-refresh'
ARCHIVES[ENCRYPTED_FOLDER] = '6a496cdb81cad8af2019c2f6636e89e9e6eda379bd1e02834c54f39743e6d56e'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-admission-refresh'] = '24927ffd3bbe73d7fb91fb86ee83483ffcdb4e76125149af80939c0a77d42f08'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-accounting-refresh'] = 'f94385874389c427f5e063990610e5f707b08255b98f790471ca8c35823f3ed6'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-material-refresh'] = '4d52bfd1fdfd668e55be04fcd1f587855d1c2da5d521403a53e7cfcf30274110'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-f698fba4'] = '39803d9813795e64a20c67fcc64a6e02daafac92eb6010390d1cfe238758a329'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-4fc0c7d8'] = '2a09ddef7cb0d4d37a84323ecffcf6ee0488d8470eea3c95ade925ea7aa12146'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-74d2b654'] = '5556dcb2cb7adf0f4a4fa8d15963d512752f849c7cc3d9b16874c9c8d3aaeadc'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-57dc821a'] = 'f7159951d2281e3b51eae7b7b9bc87cd4e277c62a48dc2bf880aff4be363d28a'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-a0e0db54'] = '35ca9a1479f2d1bab27dbed66bde85b249074becfe242d29770a8c645b86cf47'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-1024c3eb'] = 'd150fc8482a168fe5317af238be5284bf9ebcdfacf4d0a6e14d049a2802c9e58'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-68dc24e0'] = 'e2047d7cee9e11e9915666bb4cda416fc52b42744cbd857dcf50c86e5d9b2c14'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-17dca879'] = '7b7458f2b9972dc4722aae709cb7f67d1ded972c59eb3a04d1859f10c1ee5d0a'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-6d33d34d'] = '29bcd34e4c73d24873becb35aa7095c4f94728863e189b214e5fa1d190679a7d'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-e4534fe5'] = '6830885b96aa9b10052787e0805e709058bec618b8654c544861b89abbc045e5'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-6952ac57'] = '88032678059bb3a2317f0438fd21ec8bb371928060c1b3f2cbeeb066d427316d'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-636825e2'] = 'b54a5d3b3753d7e0bea23d715d07f871a6346e4f143dcaacafa5a13fb2900420'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-d6f56980'] = '05490b6850caffdcc293e1a6142fbffda08378b9cb3b79f9580bd43789245bd1'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-bc41bb91'] = '2ed67a092e68489c6197f5e4bdbb24760b0eb714279309bf5b55f9f32474b04b'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-4a8358b3'] = '51ea18a90eb52a62a6443dc92e3faa4fa4db4353272bf9319489c81e9a24b2d9'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-980a959c'] = 'f41b4f26c6d66b00763c13818a16adafe52f66def08347e5ad3280a187dea4e7'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-228c44ed'] = '69d47d572d20358735d3bcb3400c2269973cf0e677c3d706036e78396fc0960c'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-732b59a2'] = 'b9d7b441cc833275c141a0b05b477f15eedabcf7fc4023909c6e3c521868c09b'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-eae66e9d'] = 'a001c51e8a00d17440a269226c8c3b4b4749b75be8b5858778ddf3eedbe62f47'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-f0e77236'] = '2a618b7ee18633d28b935e400b7b70362a7fe31248d7a115979cb99c024d0b0e'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-0f904f94'] = '00c85977e8cedb2ba4207a2265765d004982fd8621d72e1d63ffd13857a3bbf7'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-1c08325c'] = 'c8189c64b87b501267dcfbafad01138f61374f27b421660f73a3a9d9c02b8954'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-873b419e'] = '4696962ebc2ca3eaa8c3cde9e9d454dc1d77be7f8463bb71f6f0c79bddc0af7a'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-22cc80b7'] = '4827232d6dc8f3e01704f95257d0087fc2c63beffc07da4a0ec274d4afa6853e'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-dbf58b30'] = 'f799aef58c139ced88f1e695470637c45d4979a207036cfea9a5615861c2113c'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-bc33404c'] = '3908a8b24cc43d4f4938c03ba48ae6b8625f30bdd42b92f9289fa879e53f6716'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-222b621d'] = '179f4c88c41d03b2dde57fa161bcfb4418a3b1cbd494de6b909f6eedf32ee8b4'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-266af6cb'] = 'cb56ba7d09815f3a420b8e80975b57316357f4096419e0a223eef00b1873665d'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-retry-deadlines-eca66a1b'] = '821df7e260d157f921351bd90a75dec36ea4bb4b6f32223b02e423e6c3c8398f'
FOLDER = case.ROOT / 'evidence/s05/waiter-retry-deadlines-c85becc5'
GROUP_SHA = 'a234095cb636ed671bb8fd7655a9052ad36a6da401c035b6c9f31d1587ddc452'


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def endpoint(value):
    address, port = value.rsplit(':', 1) if type(value) is str else value
    port = int(port) if type(port) is str else port
    require(address == '127.0.0.1' and type(port) is int and 0 < port < 65536, 'retry physical endpoint differs')
    return dict(address=address, port=port)


def question():
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in 'held.waiter.example'.split('.')) + b'\0\0\1\0\1'


def query_wire(ident, edns, native):
    option = struct.pack('!BHHIH', 0, 41, 1232, 0x8000 if native else 0, 0) if edns else b''
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, int(edns)) + question() + option


def request(value, native):
    wire = bytes.fromhex(value['wire_hex']); ident = int.from_bytes(wire[:2], 'big')
    edns = value['kind'] == 'edns'
    require(value['kind'] in ('edns', 'plain') and wire == query_wire(ident, edns, native), 'retry peer query changed')
    return dict(kind=value['kind'], id=ident, endpoint=endpoint(value['endpoint']), elapsed_ms=value['elapsed_ms'],
                query_sha256=hashlib.sha256(wire).hexdigest(), do=edns and native)


def response(value, requests, spec):
    late = value['kind'] == 'late-edns'; original = requests[0 if late else 1]
    require(value['kind'] in ('late-edns', 'plain'), 'retry peer response kind differs')
    expected = case.response(original['id'].to_bytes(2, 'big'), spec['late_answer'] if late else spec['answer'],
                             edns=late, ttl=spec['ttl'])
    wire = bytes.fromhex(value['wire_hex'])
    require(wire == expected and value['sent_bytes'] == len(wire) and type(value['sent_bytes']) is int,
            'retry independent response or UDP send differs')
    return dict(kind=value['kind'], id=original['id'], endpoint=endpoint(value['endpoint']), elapsed_ms=value['elapsed_ms'],
                reply_sha256=hashlib.sha256(wire).hexdigest(), sent_bytes=value['sent_bytes'])


def normalize_original(path, mode, pair, order):
    if mode == 'common': return previous.normalize_original(path, mode, pair)
    header, rows = read_capture(path); row, = rows; held = row['held']
    require(header['netns'] != header['parent_netns'], 'retry original namespace differs')
    requests = [request(value, False) for value in held['peer_events']]
    spec = case.spec()
    responses = [response(value, requests, spec) for value in held['response_events']]
    require(held['response_order'] == order and endpoint(held['response_endpoint']) == requests[1]['endpoint'], 'retry original response endpoint/order differs')
    for index, value in enumerate([*row['client_queries'], row['warm_query_hex']]):
        require(hashlib.sha256(bytes.fromhex(value)).hexdigest() == previous.query_sha(index), 'retry original client query differs')
    keep = ('both_attached', 'after_first_timeout', 'before_release', 'root_identity_stable', 'task_map_before_release',
            'queue_before_release', 'clocks', 'clients', 'after_late_cache_entries', 'after_late_root_completed',
            'after_late_waiters', 'after_late_observed_ms')
    return dict(pid=header['process'], isolated_loopback=True,
                header={k: v for k, v in header.items() if k not in ('netns', 'parent_netns')},
                replies=[previous.reply(bytes.fromhex(v['wire_hex']), i) for i, v in enumerate([*row['replies'], row['warm_reply']])],
                peer=dict(exchanges=2, source='127.0.0.1', do=False, requests=requests, responses=responses),
                held={k: held[k] for k in keep}, native_states=[], common_parent_equal=None,
                cleanup={k: row[k] for k in ('late_peer_datagrams', 'tasks_after', 'queue_after', 'cache_entries')})


def normalize_native(trial, mode, pair, order):
    if mode == 'common': return previous.normalize_native(trial, mode, pair)
    events = [json.loads(line) for line in (trial / 'raw.jsonl').read_text().splitlines()]
    ready, = [v for v in events if v['event'] == 'ready']; stopped, = [v for v in events if v['event'] == 'stopped']
    require(ready['netns'] != ready['parent_netns'] and stopped == dict(event='stopped', pid=ready['pid'], exit_code=0), 'retry native namespace/shutdown differs')
    sequence = ['ready', 'client-send', 'peer-query', 'client-send', 'peer-query', 'client-reply-before-release']
    sequence += (['peer-response', 'after-late', 'peer-response', 'client-reply'] if order == 'edns-before-plain'
                 else ['peer-response', 'client-reply', 'peer-response', 'after-late'])
    require([v['event'] for v in events] == sequence + ['warm', 'complete', 'stopped'], 'retry native phase order differs')
    for index, value in enumerate(v for v in events if v['event'] == 'client-send'):
        require(value['index'] == index and bytes.fromhex(value['wire_hex']) == case.parent.query_wire(index), 'retry native client query differs')
    warm, = [v for v in events if v['event'] == 'warm']; complete, = [v for v in events if v['event'] == 'complete']
    late, = [v for v in events if v['event'] == 'after-late']
    require(bytes.fromhex(warm['query_hex']) == case.parent.query_wire(2) and
            late['no_unread_client_reply'] is True and late['no_extra_peer'] is True, 'retry native late/warm control differs')
    requests = [request(v, True) for v in events if v['event'] == 'peer-query']
    spec = case.spec()
    responses = [response(v, requests, spec) for v in events if v['event'] == 'peer-response']
    states = [json.loads(line[len(previous.MARKER):]) for line in (trial / 'daemon.stderr').read_text().splitlines() if line.startswith(previous.MARKER)]
    require(json.loads((trial / 'resolver.json').read_bytes()) == case.native_config(caller_ms=spec['caller_ms']), 'retry default-worker configuration changed')
    return dict(pid=ready['pid'], isolated_loopback=True, header=dict(peer_observer_control=ready['peer_observer_control']),
                replies=[previous.reply(bytes.fromhex(v['wire_hex']), v['index']) for v in events if v['event'] in ('client-reply-before-release', 'client-reply')]
                        + [previous.reply(bytes.fromhex(warm['reply_hex']), 2)],
                peer=dict(exchanges=2, source='127.0.0.1', do=True, requests=requests, responses=responses),
                held=dict(clocks=complete['clocks'], clients=complete['clients'], after_late_observed_ms=late['elapsed_ms']),
                native_states=states, common_parent_equal=None, cleanup=dict(exit_code=stopped['exit_code'], no_late_work=True),
                raw_sha256=case.parent.sha(trial / 'raw.jsonl'), trace_sha256=case.parent.sha(trial / 'daemon.stderr'))


def validate_retry(value, order, native, *, spec=None):
    if spec is None:
        spec = case.spec()
    held = value['held']; clock = held['clocks']; peers = value['peer']
    previous.validate_clock(clock, caller_ms=spec['caller_ms'])
    require(clock['second_sent_ms'] >= spec['second_delay_ms'] and peers['exchanges'] == 2 and
            peers['source'] == '127.0.0.1' and peers['do'] is native, 'retry schedule or peer work differs')
    first, retry = peers['requests']
    for entry, kind, edns in ((first, 'edns', True), (retry, 'plain', False)):
        require(entry['kind'] == kind and type(entry['id']) is int and 0 <= entry['id'] <= 65535 and
                endpoint([entry['endpoint']['address'], entry['endpoint']['port']]) == entry['endpoint'] and finite(entry['elapsed_ms']) and
                entry['do'] is (edns and native) and entry['query_sha256'] == hashlib.sha256(query_wire(entry['id'], edns, native)).hexdigest(),
                'retry request identity, endpoint or wire digest differs')
    attempt = spec['native_edns_attempt_ms' if native else 'original_peer_ms']
    require(0 <= first['elapsed_ms'] < clock['second_sent_ms'] < retry['elapsed_ms'] < clock['first_reply_ms'] and
            attempt - 75 <= retry['elapsed_ms'] - first['elapsed_ms'] <= attempt + 225, 'retry did not occur before first caller timeout')
    require(native or first['id'] == retry['id'], 'original retry ID contract changed')
    kinds = ['late-edns', 'plain'] if order == 'edns-before-plain' else ['plain', 'late-edns']
    require([r['kind'] for r in peers['responses']] == kinds, 'retry response order changed')
    by_kind = {r['kind']: r for r in peers['responses']}
    for kind, requested in (('late-edns', first), ('plain', retry)):
        entry = by_kind[kind]; late = kind == 'late-edns'
        wire = case.response(requested['id'].to_bytes(2, 'big'), spec['late_answer'] if late else spec['answer'], edns=late, ttl=spec['ttl'])
        require(entry['id'] == requested['id'] and entry['endpoint'] == requested['endpoint'] and finite(entry['elapsed_ms']) and
                entry['reply_sha256'] == hashlib.sha256(wire).hexdigest() and type(entry['sent_bytes']) is int and entry['sent_bytes'] == len(wire),
                'retry response correlation, payload or endpoint changed')
    earliest = peers['responses'][0]['elapsed_ms']; plain = by_kind['plain']['elapsed_ms']; late = by_kind['late-edns']['elapsed_ms']
    require(earliest >= clock['first_reply_ms'] + spec['release_after_timeout_ms'] and
            0 <= plain - clock['release_ms'] < 50 and plain <= clock['second_reply_ms'] and
            finite(held['after_late_observed_ms']) and held['after_late_observed_ms'] >= late + spec['late_delay_ms'],
            'retry response release or late observation window changed')
    if order == 'edns-before-plain':
        require(held['after_late_observed_ms'] <= clock['release_ms'], 'plain response released during late-EDNS control')
    else:
        require(late >= clock['second_reply_ms'], 'late EDNS response sent before plain completion')
    if not native:
        before = order == 'edns-before-plain'
        require(type(held['after_late_cache_entries']) is int and held['after_late_cache_entries'] == (0 if before else 1) and
                held['after_late_root_completed'] is (not before) and
                held['after_late_waiters'] == (held['before_release'] if before else None), 'original late reply changed cache or shared-task state')


class RetryExpectations:
    """Reuse the checked schedules across rows without caching any measured outcome.

    A new validation must see fixture changes, even when the previous report
    used the same paths in the same process.
    """

    def __init__(self, *, legacy=False):
        self.spec = case.spec(legacy=legacy)
        self.deadline = previous.DeadlineExpectations()
        reference = case.ROOT / self.spec['parents']['reference']['path']
        self.assemblies = json.loads(reference.read_bytes())['process_headers'][0]['assemblies']


def validate_observation(row, build, *, expected=None):
    if expected is None:
        expected = RetryExpectations()
    spec = expected.spec
    value = row['observation']; role = row['role']; mode = row['mode']
    require(type(value['pid']) is int and value['pid'] > 0 and value['isolated_loopback'] is True and previous.digest(row['log_sha256']), 'retry process provenance missing')
    previous.validate_wire(value, mode, expected=expected.deadline)
    if mode == 'common':
        require(value['peer']['exchanges'] == 1 and value['peer']['source'] == '127.0.0.1' and
                value['peer']['do'] is (role in ('stock', 'observer')), 'retry common peer work differs')
    if role in ('legacy', 'original'):
        header = value['header']
        require(header['assemblies'] == expected.assemblies and header['runtime'] == '10.0.16' and header['processors'] == header['active_limit'] == 1 and
                header['peer_observer_control'] is True and value['cleanup'] == dict(late_peer_datagrams=0, tasks_after=0, queue_after=0, cache_entries=1) and
                all(type(v) is int for v in value['cleanup'].values()),
                'retry original runtime, loaded assemblies or cleanup differs')
        if role == 'original':
            from verify_original_waiter_lifecycle import CALIBRATION
            require(header['runner_sha256'] == build['original']['binary_sha256'] and header['waiter_calibration'] == CALIBRATION and
                    previous.digest(header['corelib']['sha256']) and header['corelib']['identity'].startswith('System.Private.CoreLib, Version=10.0.0.0,') and
                    header['client_timeout_ms'] == (spec['caller_ms'] if mode == 'deadline' else 3000) and
                    header['forwarder_timeout_ms'] == (spec['original_peer_ms'] if mode == 'deadline' else 1000), 'retry original settings/observer differ')
        if mode == 'deadline':
            previous.validate_original_state(value, row['transports'], expected=expected.deadline,
                                             caller_ms=spec['caller_ms'])
        else:
            require(value['common_parent_equal'] is True, 'retry original common input changed')
    else:
        require(value['cleanup'] == dict(exit_code=0, no_late_work=True) and type(value['cleanup']['exit_code']) is int and
                value['cleanup']['no_late_work'] is True, 'retry native cleanup differs')
        previous.validate_native_state(value, mode, role, worker_ms=spec['worker_ms'], caller_ms=spec['caller_ms'])
        if mode == 'deadline':
            previous.validate_clients(value['held']['clients'], row['transports'], expected=expected.deadline)
    if mode == 'deadline':
        validate_retry(value, row['order'], role in ('stock', 'observer'), spec=spec)


def identity(row):
    return row['mode'], row['order'], tuple(row['transports']), row['repeat']


def comparison(rows):
    originals = {identity(r): r['observation'] for r in rows if r['role'] == 'original'}
    observers = {identity(r): r['observation'] for r in rows if r['role'] == 'observer'}
    differences = dict(flags=0, rcode=0, address=0, errors=0); count = matches = ttl_delta = do_difference = 0
    for row in rows:
        if row['role'] != 'stock': continue
        original, stock, observed = originals[identity(row)], row['observation'], observers[identity(row)]
        do_difference += original['peer']['do'] != stock['peer']['do']
        for a, b, c in zip(original['replies'], stock['replies'], observed['replies'], strict=True):
            require(a['query_sha256'] == b['query_sha256'] == c['query_sha256'], 'retry comparison inputs differ')
            require({k: v for k, v in b.items() if k not in ('reply_sha256', 'ttl')} == {k: v for k, v in c.items() if k not in ('reply_sha256', 'ttl')} and
                    (b['reply_sha256'] == c['reply_sha256'] or b['ttl'] != c['ttl']), 'retry observer changed client outcome')
            count += 1; matches += a['reply_sha256'] == b['reply_sha256']
            for key in differences: differences[key] += a[key] != b[key]
            if a['ttl'] is not None: ttl_delta = max(ttl_delta, abs(a['ttl'] - b['ttl']), abs(b['ttl'] - c['ttl']))
    return dict(paired_replies=count, differences=differences, matching_reply_hashes=matches,
                maximum_ttl_delta=ttl_delta, upstream_do_differences=do_difference, approval='pending independent review')


def validate(report, *, require_current=True):
    require(type(report['schema']) is int and report['schema'] in (1, 2), 'unknown retry schedule')
    expected = RetryExpectations(legacy=report['schema'] == 1)
    spec = expected.spec
    build = report['build']; commit = build['source_commit']
    require((report['schema'], report['case'], report['schedule']) == (spec['schema'], spec['case'], spec['schedule']) and
            build['source_sha256'] == case.source(commit, native_parent=build.get('native_parent')), 'retry campaign/source identity differs')
    validate_runtime_source(build['runtime_source'], case.ROOT, commit, require_current=require_current)
    require(not require_current or report['schema'] == 2, 'current default worker retry schedule required')
    reference = case.native_parent_reference(build.get('native_parent'))
    baseline = json.loads((case.ROOT / reference['path']).read_bytes())['build']
    require(build['native_parent_sha256'] == reference['sha256'] == build['source_sha256'][reference['path']] and
            all(build[k] == baseline[k] for k in ('legacy', 'stock', 'observer')), 'retry native/legacy binaries substituted')
    validate_runtime_source(baseline['runtime_source'], case.ROOT, baseline['source_commit'], require_current=require_current)
    validate_runtime_source(build['stock']['runtime_source'], case.ROOT, build['stock']['source_commit'], require_current=require_current)
    require(build['original']['sdk'] == '10.0.405' and previous.digest(build['original']['binary_sha256']) and
            build['original']['program_sha256'] == hashlib.sha256(case.original_source(commit).encode()).hexdigest() and
            previous.digest(build['original']['build_log_sha256']), 'retry original build/observer source differs')
    require([(r['role'], r['mode'], r['order'], r['transports'], r['repeat']) for r in report['results']] == case.profiles(), 'retry matrix incomplete/reordered')
    seen = set()
    for row in report['results']:
        validate_observation(row, build, expected=expected)
        require(row['observation']['pid'] not in seen, 'retry process reused'); seen.add(row['observation']['pid'])
    require(report['comparison'] == comparison(report['results']), 'retry measured comparison changed')
    return len(seen)


def verify_archive(folder=ARCHIVE_FOLDER):
    from reviewed_evidence import verify_group
    require(folder in ARCHIVES, 'unregistered retry deadline archive')
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'], ARCHIVES[folder],
                 'historical default-worker caller retry deadlines')
    return validate(json.loads((folder / 'report.json').read_bytes()), require_current=False)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    from reviewed_evidence import verify_group
    for archived in ARCHIVES:
        require(verify_archive(archived) == 56, 'retry deadline historical matrix incomplete')
    require(GROUP_SHA is not None, 'retry deadline campaign not qualified')
    verify_group(case.ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'], GROUP_SHA, 'default-worker caller retry deadlines')
    require(json.loads((FOLDER / 'inputs.json').read_bytes()) == case.spec(),
            'retry deadline refresh changed the frozen inputs')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), require_current=require_current)


if __name__ == '__main__':
    print(verify(), 'default-worker retry deadline processes verified; independent review remains open.')
