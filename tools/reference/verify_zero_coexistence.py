"""Verify native zero-cap coexistence, isolated expiry and signed reply evidence."""

from collections import Counter
import gzip
import hashlib
import ipaddress
import json
import re
import subprocess

from committed_sources import source_digests
from compare_resolver_validation import same_record
from paired_rust_reports import candidates
from compare_resolver_validation_ecs import option_rows
from observe_s05_cache import POOL, PROBE, overlay, validate_snapshots
import native_observer_build
import native_stock_build
from replay_resolver_service import require
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from runtime_source import same_runtime_source
from zero_coexist_case import ENVIRONMENT_REQUIREMENTS, INPUT, ROOT, SOURCES, load_spec, profiles


FOLDER = ROOT / 'evidence/s05/native-zero-coexistence'
SOURCE = '2001:db8::22'
CURRENT_CAPTURE = 'b4c6ad91'
CHAIN = [('lab.example.com.', 'DNSKEY'), ('lab.example.com.', 'DS'),
         ('example.com.', 'DNSKEY'), ('example.com.', 'DS'),
         ('com.', 'DNSKEY'), ('com.', 'DS'), ('.', 'DNSKEY')]


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)


def validate_capture_environment(record, *, require_current):
    schema = record.get('schema')
    if type(schema) is int and schema == 1:
        require(not require_current, 'legacy zero-cap capture has no bound dependency profile')
        return
    require(type(schema) is int and schema == 2, 'zero-cap capture schema differs')
    digests = record.get('environment_requirements_sha256')
    expected = {path: hashlib.sha256(historical(record['source_commit'], path)).hexdigest()
                for path in ENVIRONMENT_REQUIREMENTS}
    require(digests == expected, 'zero-cap capture dependency manifests differ from their source commit')
    if require_current:
        current = {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
                   for path in ENVIRONMENT_REQUIREMENTS}
        require(digests == current, 'zero-cap capture dependencies differ from current requirements')


def expected_reads(row, spec):
    first, expires, family = row['first'], row['expires'], row['family']
    other = 'covering' if first == 'global' else 'global'
    survivor = 'covering' if expires == 'global' else 'global'
    values = spec['answers']
    current = {kind: values[('refreshed-' if kind == expires else '') + kind]
               for kind in ('global', 'covering')}
    host = ipaddress.ip_address(spec['clients'][str(family)]).max_prefixlen
    explicit = dict(address=spec['clients'][str(family)], source=host, scope=0)
    zero = dict(address=spec['source_zero'][str(family)], source=0, scope=0)
    def subnet(kind):
        return None if kind == 'global' else explicit
    return [
        ('warm-trust', None, None, 30000),
        ('cold-' + first, values[first], subnet(first), 30001 if first == 'global' else 30002),
        ('cold-' + other, values[other], subnet(other), 30001 if other == 'global' else 30002),
        ('warm-global', values['global'], None, 30003),
        ('warm-covering', values['covering'], explicit, 30004),
        ('warm-zero', values['covering'], zero, 30005),
        ('after-expiry-survivor', values[survivor], subnet(survivor), 30006),
        ('refresh-expired', values['refreshed-' + expires], subnet(expires), 30007),
        ('warm-refreshed-global', current['global'], None, 30008),
        ('warm-refreshed-covering', current['covering'], explicit, 30009),
        ('warm-refreshed-zero', current['covering'], zero, 30010),
    ]


def validate_build(record, role, *, require_current=True):
    build = record['build']
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=require_current)
    require(same_runtime_source(ROOT, build['source_commit'], record['source_commit']),
            'build and replay runtime bindings differ')
    if build.get('recipe_source_sha256'):
        require(role == 'stock' and build['role'] == role and
                build['binary_sha256'] == record['daemon_sha256'],
                'zero-cap current stock build binding differs')
        native_stock_build.validate(build, require_current=require_current)
        return
    if role == 'observer' and 'ordinary_build' in build:
        ordinary = build['ordinary_build']
        observer = {key: value for key, value in build.items()
                    if key not in ('ordinary_build', 'role')}
        build_commit = ordinary['source_commit']
        rendered = overlay(historical(build_commit, POOL).decode(),
                           historical(build_commit, PROBE).decode()).encode()
        require(build['role'] == role and build['binary_sha256'] == record['daemon_sha256'] and
                same_runtime_source(ROOT, ordinary['source_commit'], record['source_commit']) and
                observer['path'] == str(POOL) and observer['overlay_sha256'] == record['overlay_sha256'],
                'zero-cap current observer build binding differs')
        native_stock_build.validate(ordinary, require_current=require_current)
        native_observer_build.validate(ROOT, observer, ordinary, rendered, current=require_current)
        return
    require(build['schema'] == 1 and build['role'] == role and build['exit_code'] == 0 and
            build['binary_sha256'] == record['daemon_sha256'] and
            build['cargo_lock_sha256'] == hashlib.sha256(historical(build['source_commit'], 'Cargo.lock')).hexdigest()
            and build['rustc'].startswith('rustc 1.99.1 ') and build['cargo'].startswith('cargo 1.99.1 '),
            'zero-cap build identity or toolchain differs')
    require(build['features'] == ['tdns-resolver/fixture-roots'] and build['profile'] == 'dev' and
            build['environment'] == dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_BUILD_JOBS='6') and
            build['cargo_args'] == ['build', '-p', 'tdnsd', '--locked', '--offline', '--features',
                                    'tdns-resolver/fixture-roots'] and build['isolated_target'] is True and
            re.fullmatch('[a-f0-9]{64}', build['build_log_sha256']) and
            re.fullmatch('[a-f0-9]{64}', build['binary_sha256']), 'zero-cap build configuration differs')
    if role == 'observer':
        expected = overlay(historical(build['source_commit'], POOL).decode(),
                           historical(build['source_commit'], PROBE).decode()).encode()
        require(record['overlay_sha256'] == build['instrumented_pool_sha256'] ==
                hashlib.sha256(expected).hexdigest(), 'zero-cap observer overlay differs')


def validate_replies(row, spec):
    expected = expected_reads(row, spec)
    replies = row['replies']
    require(len(replies) == len(expected), 'zero-cap reply phase missing')
    validating, first, expires = row['validating'], row['first'], row['expires']
    bootstrap, cold, refresh = (7, 17, 19) if validating else (1, 3, 4)
    first_cold = (10 if first == 'global' else 16) if validating else 3
    counts = [bootstrap, first_cold, *([cold] * 5), *([refresh] * 4)]
    require(len(counts) == len(expected), 'zero-cap verifier phase count differs')
    for index, (reply, (phase, address, ecs, ident), count) in enumerate(zip(replies, expected, counts, strict=True)):
        fields = dict(phase=phase, id=ident, address=address, kind='DNSKEY' if index == 0 else 'A',
                      ad=validating, do=True, signatures=[15], ecs=ecs,
                      independently_verified_signature=True, peer_queries=count)
        require(same_record({key: value for key, value in reply.items() if key != 'ttl'}, fields),
                'zero-cap selected answer, echo, validation or peer work differs')
        lifetime = spec['long_ttl']
        if index in (1, 2):
            lifetime = spec['short_ttl'] if phase == 'cold-' + expires else spec['long_ttl']
        elif index in (3, 4, 5):
            lifetime = spec['short_ttl'] if address == spec['answers'][expires] else spec['long_ttl']
        require(type(reply['ttl']) is int and 1 <= reply['ttl'] <= lifetime,
                'zero-cap reply TTL outside the declared lifetime')
        if index in (0, 1, 2, 7):
            require(reply['ttl'] == lifetime, 'zero-cap cold or refreshed TTL differs')
    network = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    counts = Counter({(spec['leaf'], 'A', None): 2 if expires == 'global' else 1,
                      (spec['leaf'], 'A', network): 2 if expires == 'covering' else 1})
    if validating:
        counts.update({(name, kind, None): 2 for name, kind in CHAIN})
        counts[(spec['leaf'], 'DNSKEY', None)] = 4
    else:
        counts[(spec['leaf'], 'DNSKEY', None)] = 1
    require(Counter((q['name'], q['type'], q['ecs']) for q in row['queries']) == counts,
            'zero-cap peer scope or trust-chain work differs')
    for query in row['queries']:
        require(query['source'] == SOURCE and query['transport'] == ('dot' if row['transport'] == 'dot' else 'h2')
                and query['rd'] is query['do'] is True and query['cd'] is validating,
                'zero-cap peer route or validation flags differ')
        if query['ecs'] is not None:
            # The captured field contains the OPT option sequence. Validating
            # native requests also carry the DNSSEC-algorithm-understood option.
            options = option_rows(bytes.fromhex(query['ecs_wire']))
            expected = ([(5, bytes([8, 10, 13, 14, 15]))] if validating else [])
            expected.append((8, bytes([0, 1 if row['family'] == 4 else 2, 0, 0])))
            require(options == expected, 'zero-cap outbound ECS or algorithm-understood option differs')


def validate_cache(row, spec):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require(len(snapshots) == 11 and [s['event'] for s in snapshots] ==
            ['publish'] * 3 + ['warm'] * 4 + ['publish'] + ['warm'] * 3,
            'zero-cap publication or selection observation missing')
    network = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    host = 32 if row['family'] == 4 else 128
    expected = expected_reads(row, spec)
    counts = [1, 2, 3, 3, 3, 3, 2 if row['expires'] == 'covering' else 3, 3, 3, 3, 3]
    scopes = [0, int(row['first'] == 'covering'), 1, 1, 1, 1,
              0 if row['expires'] == 'covering' else 1, 1, 1, 1, 1]
    for index, (snapshot, (phase, address, ecs, _)) in enumerate(zip(snapshots, expected, strict=True)):
        require(snapshot['pid'] == row['process'] and snapshot['name'] == spec['leaf'] and
                snapshot['entry_count'] == counts[index] and snapshot['scope_count'] == scopes[index] and
                snapshot['failure_count'] == 0 and snapshot['flight_count'] == (1 if index == 1 else 0)
                and snapshot['request_in_flight'] is False, 'zero-cap cache accounting or process differs')
        require(snapshot['route'] == snapshot['generation'] == 0 and snapshot['need_signatures'] is True and
                snapshot['unchecked'] is False and snapshot['ecs'] == (network if ecs else None) and
                snapshot['client_source'] == (ecs['source'] if ecs else None), 'zero-cap lookup partition differs')
        expired = []
        for entry in snapshot['entries']:
            require(entry['route'] == entry['generation'] == 0 and entry['name'] == spec['leaf'] and
                    entry['need_signatures'] is entry['signatures_requested'] is entry['positive'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['validating'] is row['validating'] and entry['charge'] > 0,
                    'zero-cap cache proof or route metadata differs')
            scoped = entry['ecs'] is not None
            require(entry['ecs'] == entry['network'] == (network if scoped else None) and
                    entry['client_source'] == (host if scoped else None) and
                    entry['scope_use'] == ('Covering' if scoped else None) and
                    entry['answer_scope'] == ('Some(Reported(0))' if scoped else 'None'),
                    'zero-cap covering or unscoped storage identity differs')
            if not entry['fresh']:
                expired.append(entry)
            else:
                require(entry['eligible'] is True, 'zero-cap live entry became ineligible')
        require(len(expired) == (1 if index == 6 and row['expires'] == 'global' else 0),
                'zero-cap entry expired in the wrong phase')
        if expired:
            entry, = expired
            require(entry['ecs'] is None and entry['ttl'] == spec['short_ttl'] and entry['eligible'] is False,
                    'zero-cap expired global entry remained selectable')
        if snapshot['event'] == 'warm':
            selected = [entry for entry in snapshot['entries'] if entry['selected'] is True]
            require(len(selected) == 1 and snapshot['cached'] is True and selected[0]['fresh'] is True and
                    selected[0]['eligible'] is True and selected[0]['ecs'] == (network if ecs else None),
                    'zero-cap warm selection used the wrong or expired entry')
        else:
            require(snapshot['cached'] is None and all(entry['selected'] is None for entry in snapshot['entries']),
                    'zero-cap publication was mislabeled as a warm hit')
    for index in (2, 3, 4, 5):
        scoped = [entry for entry in snapshots[index]['entries'] if entry['ecs'] is not None]
        require(len(scoped) == 1 and scoped[0]['ttl'] ==
                (spec['short_ttl'] if row['expires'] == 'covering' else spec['long_ttl']),
                'zero-cap scoped TTL differs from its independent input')
    require(all(entry['ttl'] == spec['long_ttl'] for entry in snapshots[7]['entries']),
            'zero-cap expired entry survived refresh')


def validate(record, role, *, require_current=True):
    spec = load_spec()
    require(type(record['schema']) is int and record['schema'] in (1, 2) and record['case'] == spec['case'] and
            record['schedule'] == spec['schedule'] and record['role'] == role, 'zero-cap case identity differs')
    validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'], require_current=require_current)
    validate_capture_environment(record, require_current=require_current)
    require(record['source_sha256'] == source_digests(ROOT, record['source_commit'], SOURCES) and
            record['source_sha256'][INPUT] == hashlib.sha256((ROOT / INPUT).read_bytes()).hexdigest(),
            'zero-cap capture source or independent input differs')
    expected_tools = dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0')
    if record['schema'] == 2:
        expected_tools.update(hpack='4.2.0', hyperframe='6.2.1')
    require(record['tools'] == expected_tools,
            'zero-cap independent observer tools differ')
    validate_build(record, role, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['first'], r['expires'], r['repeat']) for r in rows]
            == list(profiles(spec)), 'zero-cap profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) == 64 and all(type(pid) is int and pid > 0 for pid in ids),
            'zero-cap daemon process reused')
    for row in rows:
        require(type(row['validating']) is bool and type(row['family']) is int and
                re.fullmatch(r'net:\[\d+\]', row['namespace']) and
                re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
                row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
                re.fullmatch('[a-f0-9]{64}', row['anchor_sha256']), 'zero-cap isolation or anchor identity differs')
        require(same_record(row['authority'], dict(rcode=0, aa=True,
                address=spec['authority']['address'], peer_queries=0)),
                'zero-cap co-hosted authority control missing')
        validate_replies(row, spec)
        if role == 'observer':
            validate_cache(row, spec)
        else:
            require(row['snapshots'] == [], 'stock emitted zero-cap observations')
    return ids


def rust_reports(folder, *, require_current):
    paths = [folder / name for name in ('inputs.json', 'stock.json', 'observer.json')]
    digest = hashlib.sha256()
    for path in paths:
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f'{checksum}  {path.relative_to(ROOT).as_posix()}\n'.encode())
    require(digest.hexdigest() in {
        '7b234b3568e5ebd5514fe5f5de46f33ac4cb8a8e634d3b8362a8fee8691305c1',
        '73a70a8956f9e7b53592cdbc0408010850a7ed77b04aedf4f285087e1944011d',
    }, 'native zero-cap coexistence observations changed. Review the evidence before updating its digest.')
    records = candidates(folder, {
        '608c18b5': '0e4fc70144796e4960fa5ed2ae2272d2bef1a9f2a3e469dcb3d762d512421efd',
        'd91aae8d': 'c724917e318728a415a9ae5578ca29d255edb2b3faadf7ac32c9d63324b57188',
        'a7330b6f': '1a50029a33d8a07b7955758828c10ed668c50fbf429fbe91519591d14f2fd3e2',
        '0ffdc971': '419fe82fe5bac4f424d646824049ecbc3906d269c270e10d97618ebe0dc5e38e',
        'bc8be5d9': '8d3f1114786bfafbbe6d1dc7e93441b8d04c8711663f682d26b710a2edba7494',
        '6e772bdb': '30abf883b2f3cb23a092930654d7001d201f1962ad22b481e89debf4b084a55b',
        '97b09ef5': '7e71de0da6de7c36e98a66efbcd5d98438f8307586e54cfad7cb6533d438532d',
        '83de0832': '101033d51c8592d4c974da7bc5782653cf99e538c05567c5a10882a6c4aaed6d',
        'b142287c': 'b70ee26b9e719a81db40b114ea92c3b8b983570c54b9868b82dcd7a4b225e644',
        'ee75756b': '45687b95ebfaea9fa49bff536206a5bfe09b177af7fb395c267e2a51bf5f7b5f',
        'b4c6ad91': 'a95444d843dce96c23a87a8721fa86d4cdac70cc70d196646a3c9671d6fec7c9',
    }, require_current=require_current, current=CURRENT_CAPTURE)
    if require_current:
        direct = {role: json.loads((folder / f'{role}.json').read_bytes()) for role in ('stock', 'observer')}
        require(records == direct, 'zero-cap direct and compressed current reports differ')
    return records


def repeat_reports(folder):
    verify_group(ROOT, [folder / 'rust-937718fd.json.gz'],
                 'a510d9b871944d20697e15f96b1851afc39a0f1294fce5639666978e0be5275d',
                 'historical zero coexistence repeat')
    verify_group(ROOT, [folder / 'rust-0ffdc971-repeat.json.gz'],
                 '6562e4b369114f9db4d708bd84283dd93536aed115acc27ffbcca5eb28e9c1ab',
                 'previous repeat at 0ffdc971')
    verify_group(ROOT, [folder / 'rust-bc8be5d9-repeat.json.gz'],
                 '98f9b2cfebfc5b4462c84d437679fc55c24c59e2320e8260ffb5a40677d9ed69',
                 'previous repeat at bc8be5d9')
    verify_group(ROOT, [folder / 'rust-6e772bdb-repeat.json.gz'],
                 'fd175faee38a213b24e4f39ed56521ea90773b4be85a321bebd8d18f1ece65c2',
                 'previous repeat at 6e772bdb')
    verify_group(ROOT, [folder / 'rust-97b09ef5-repeat.json.gz'],
                 'b03cc7c3ecf19bb4f46545d6fa467dd964501e3608a22aa90d4b82750787e10f',
                 'previous repeat at 97b09ef5')
    verify_group(ROOT, [folder / 'rust-83de0832-repeat.json.gz'],
                 '6d5df6bcf318e7ad2b3c478b9f5aaf93b8e5992a9c6ae620aeb358522cdf5e9f',
                 'previous repeat at 83de0832')
    verify_group(ROOT, [folder / 'rust-b142287c-repeat.json.gz'],
                 '3568b44fd60b8b2e47ccbcc6311cc2c5a2f75ab58ff4d49ec4f8aec87dd31aa7',
                 'previous repeat at b142287c')
    verify_group(ROOT, [folder / 'rust-ee75756b-repeat.json.gz'],
                 'd71292fb0c15b80260b993a5f3e4969d2d79206d263b26606c4d1ee21ed18648',
                 'archived zero coexistence repeat at ee75756b')
    path = folder / f'rust-{CURRENT_CAPTURE}-repeat.json.gz'
    verify_group(ROOT, [path],
                 '75cc68c10bff63f301b666d241f9629b2058c4c099a28d9cee6c1ff3c2da5023',
                 'current zero coexistence repeat')
    records = json.loads(gzip.decompress(path.read_bytes()))
    require(type(records) is dict and set(records) == {'stock', 'observer'},
            'current zero-cap Rust replay roles differ')
    return records


def verify(folder=FOLDER, *, require_current=True):
    rust = rust_reports(folder, require_current=require_current)
    size = validate_pair(rust, require_current=require_current)
    if require_current:
        require(validate_pair(repeat_reports(folder), require_current=True) == size,
                'zero-cap repeat profile count differs')
    return size


def validate_pair(rust, *, require_current):
    ids, binaries, baseline = set(), set(), None
    for role in ('stock', 'observer'):
        record = rust[role]
        observed = validate(record, role, require_current=require_current)
        require(ids.isdisjoint(observed), 'zero-cap daemon reused across binaries')
        ids.update(observed)
        require(record['daemon_sha256'] not in binaries, 'zero-cap observer substituted for stock')
        binaries.add(record['daemon_sha256'])
        outcomes = [[{key: value for key, value in reply.items() if key != 'ttl'} for reply in row['replies']]
                    for row in record['results']]
        require(baseline is None or same_record(outcomes, baseline),
                'zero-cap observer changed client replies or peer work')
        baseline = outcomes
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'native zero-cap daemons verified; independent review remains open.')
