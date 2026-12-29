"""Cross-check older wire fixtures with a disposable publication probe."""
import json
from pathlib import Path
import sys
import tempfile

from compare_policy_lists import require
from observe_cache import instrument, MARKER, POOL
import replay_native_ecs_private as private
import replay_native_ecs_stale_zero_ttl as scoped
import replay_native_ecs_v6_cap as v6
import replay_native_stale_referral as referral
import replay_native_stale_zero_ttl as zero


def install():
    instrument()
    code = POOL.read_text()
    # A plain client can publish under the signature-capable upstream key.
    lookup = 'let entry = state.cache.get(key);'
    require(code.count(lookup) == 1, 'cache lookup changed')
    code = code.replace(lookup, lookup + """
    let mut alternate = key.clone();
    alternate.need_signatures = !key.need_signatures;
    let other = state.cache.get(&alternate);
    let published = entry.or(other);""")
    field = '"exact": entry.is_some(),'
    require(code.count(field) == 1, 'cache observer changed')
    POOL.write_text(code.replace(field, field + '''
        "alternate": other.is_some(),
        "requested": key.need_signatures,
        "ttl": published.map(|cached| cached.answer.ttl),
        "retry": published.is_some_and(|cached| cached.retry.is_some()),
        "fresh": published.is_some_and(|cached| cached.fresh()),'''))


def exercise():
    with tempfile.TemporaryDirectory() as tmp:
        schema = json.loads(private.INPUT.read_bytes())
        observations = [private.capture_scenario(schema, scenario, Path(tmp))
                        for scenario in schema['scenarios']]
        rows, raw = zip(*observations, strict=True)
        require(len({item['process'] for item in raw}) == 3, 'private client process reused')
        private.validate_candidate(rows, schema)
    for fixture in (v6, scoped):
        with tempfile.TemporaryDirectory() as tmp:
            inputs, reference = fixture.fixture()
            result, _ = fixture.capture(Path(tmp), inputs, reference)
            fixture.validate_candidate(result, inputs)
    for fixture in (zero, referral):
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(fixture.INPUT.read_bytes())
            fixture.validate_candidate(fixture.capture(Path(tmp), spec), spec)


def verify(path):
    rows = [json.loads(line[len(MARKER):]) for line in Path(path).read_text().splitlines()
            if line.startswith(MARKER)]
    require(len(rows) == 13, f'unexpected number of publications {len(rows)}')
    left, right = '198.51.100.0/24', '198.51.101.0/24'
    expected = [
        ('lab.example.com', None, None, 60, False, {}) for _ in range(3)
    ] + [
        ('ecs-v6-cap.lab.example.com', 64, 56, 120, False, {'2001:db8:1:100::/56':120}),
        ('scoped-refresh.example', 25, 24, 1, False, {left:1}),
        ('scoped-refresh.example', 25, 24, 60, False, {left:1, right:60}),
        ('scoped-refresh.example', 25, 24, None, False, {right:60}),
        ('scoped-refresh.example', 25, 24, 60, False, {left:60, right:60}),
        ('zero-ttl.lab.example.com', None, None, 1, False, {}),
        ('zero-ttl.lab.example.com', None, None, None, False, {}),
        ('zero-ttl.lab.example.com', None, None, 60, False, {}),
        ('referral.lab.example.com', None, None, 1, False, {}),
        ('referral.lab.example.com', None, None, 1, True, {}),
    ]
    for row, (name, source, outbound, ttl, retry, entries) in zip(rows, expected, strict=True):
        promoted = name == 'zero-ttl.lab.example.com'
        require(row['name'].rstrip('.') == name and row['source'] == source and row['outbound'] == outbound
                and row['ttl'] == ttl and row['exact'] == (ttl is not None and not promoted)
                and row['alternate'] == (ttl is not None and promoted)
                and row['requested'] == (not promoted) and row['retry'] == retry
                and row['fresh'] == (ttl is not None and not retry) and not row['flight'] and not row['failure']
                and len(row['entries']) == len(entries)
                and {e['network']:e['ttl'] for e in row['entries']} == entries, f'unexpected publication {row}')
    print(json.dumps(rows, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1] == '--install':
        install()
    elif sys.argv[1] == '--check':
        verify(sys.argv[2])
    else:
        exercise()
