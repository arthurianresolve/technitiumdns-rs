"""S05-STALE-ZERO-DENIAL. Instrument only a disposable copy and compare against stock."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import replay_native_ecs_zero_denial as replay
from compare_policy_lists import require


POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = Path(__file__).with_name('cache_observer.rs')
MARKER = 'synthetic-cache '


def instrumented_source(source, observer, *, identify_process=False):
    original = '            sender.send_replace(Some(result));'
    require(source.count('            state.flights.remove(&self.key);\n' + original) == 1
            and source.count(original) == 1, 'resolver publication point changed')
    log = ('eprintln!("synthetic-cache {} {snapshot}", std::process::id());' if identify_process
           else 'eprintln!("synthetic-cache {snapshot}");')
    probe = '''            let snapshot = observe_cache(&state, &self.key, self.limits);
            sender.send_replace(Some(result));
            drop(state);
            ''' + log
    return source.replace(original, probe) + '\n' + observer


def instrument():
    require((Path('.git').is_file()
             and subprocess.check_output(
                 ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates']) == b''),
            'instrument only an explicitly selected clean disposable worktree')
    source = POOL.read_text()
    POOL.write_text(instrumented_source(source, PROBE.read_text()))


def verify(rows, spec):
    require(len(rows) == 8, 'expected four publications per name')
    for scenario, offset in zip(spec['scenarios'], (0, 4), strict=True):
        expected = {}
        for index, step in enumerate(scenario['steps'][:4]):
            row = rows[offset + index]
            if step['peer_kind'] == 'denial':
                del expected['198.51.0.0/16']
            else:
                network = ('198.51.0.0/16' if index == 0 else step['address'] + '/24')
                ttl = step['peer_ttl']
                expected[network] = dict(network=network, ttl=ttl,
                                         stale_until_secs=ttl + spec['stale_window'],
                                         validating=False, retry=False, fresh=True)
            require(row['name'].rstrip('.') == scenario['name'] and
                    row['route'] == rows[0]['route'] and row['generation'] == rows[0]['generation']
                    and row['source'] == step['source'] and row['outbound'] == spec['max_source']
                    and row['exact'] is (index != 2) and row['failure'] is False
                    and row['flight'] is False and row['entries'] == [expected[k] for k in sorted(expected)],
                    f'cache publication {offset + index} differs: {row}')


def verify_pair(record, spec, stock_paths):
    a, b = json.loads(record.read_bytes())
    require(a['pid'] != b['pid'] and a['rows'] == b['rows'] and a['binary'] == b['binary']
            and a['instrumented_pool'] == b['instrumented_pool'], 'instrumented pair differs')
    for item, stock in zip((a, b), stock_paths, strict=True):
        provenance = json.loads(stock.read_bytes())['provenance']
        require(item['source'] == provenance['source_commit'] and item['stock'] == replay.sha(stock)
                and item['probe'] == replay.sha(PROBE) and item['controls'] == 6
                and item['binary'] != provenance['daemon_executable_sha256'], 'cache provenance differs')
        verify(item['rows'], spec)


def run():
    spec, original = replay.inputs_and_reference()
    replay.isolated()
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        with tempfile.TemporaryFile() as log:
            previous = os.dup(2)
            try:
                os.dup2(log.fileno(), 2)
                pid, result, _ = replay.capture(folder, Path(sys.argv[1]), spec, original)
            finally:
                os.dup2(previous, 2)
                os.close(previous)
            log.seek(0)
            rows = [json.loads(line[len(MARKER):]) for line in log.read().decode().splitlines()
                    if line.startswith(MARKER)]
    stock = json.loads(Path(sys.argv[2]).read_bytes())
    require(replay.comparable(stock['result']) == replay.comparable(result),
            'instrumented client or peer observation differs from stock')
    for a, b in zip(replay.ttl_values(stock['result']), replay.ttl_values(result), strict=True):
        require((a is None and b is None) or (type(a) is int and type(b) is int and abs(a - b) <= 2),
                'instrumented TTL differs from stock')
    verify(rows, spec)
    for field in ('source', 'outbound', 'entries', 'flight', 'failure', 'exact'):
        changed = [*rows]
        changed[2] = dict(changed[2], **{field: None})
        try:
            verify(changed, spec)
        except ValueError:
            continue
        raise ValueError(f'accepted missing {field}')
    print(json.dumps(dict(pid=pid, rows=rows, controls=6, binary=replay.sha(Path(sys.argv[1])),
                          source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                          probe=replay.sha(PROBE), instrumented_pool=replay.sha(POOL),
                          stock=replay.sha(Path(sys.argv[2])))))


if __name__ == '__main__':
    if sys.argv[1:] == ['--instrument']:
        instrument()
    else:
        run()
