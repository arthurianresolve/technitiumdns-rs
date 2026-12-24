"""Observe native cache state while reusing independently frozen wire replays."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]
POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = Path('tools/reference/s05_cache_observer.rs')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def overlay(source, probe):
    def replace(before, after):
        nonlocal source
        require(source.count(before) == 1, 'S05 cache observation anchor changed')
        source = source.replace(before, after)

    replace('            sender.send_replace(Some(result));', '''
            let snapshot = observe_s05_cache(&state, &self.key, self.limits, "publish", None);
            sender.send_replace(Some(result));
            drop(state);
            emit_s05_cache(snapshot);''')
    replace('                return Ok(hit);', '''
                let snapshot = observe_s05_cache(&state, &key, limits, "warm", Some(&hit));
                drop(state);
                emit_s05_cache(snapshot);
                return Ok(hit);''')
    # Keep the exact hit arguments used by each production revision. The
    # accounting runtime passes the configured stale-reply limits explicitly.
    checked = 'state.cache[&selected].hit'
    forms = [args for args in ('()', '(limits)') if source.count(f'return Ok({checked}{args});') == 1]
    require(len(forms) == 1, 'S05 checked cache hit changed')
    args, = forms
    replace(f'                    return Ok({checked}{args});', f'''
                    let hit = {checked}{args};
                    let snapshot = observe_s05_cache(&state, &key, limits, "checked", Some(&hit));
                    drop(state);
                    emit_s05_cache(snapshot);
                    return Ok(hit);''')
    # These three return sites exercise different stale and CD paths.
    before = f'return Ok(entry.hit{args});'
    require(source.count(before) == 3, 'S05 stale observation return sites changed')
    for event in ('checked-stale', 'retry', 'fallback'):
        source = source.replace(before, f'''let hit = entry.hit{args};
                    let snapshot = observe_s05_cache(&state, &key, limits, "{event}", Some(&hit));
                    drop(state);
                    emit_s05_cache(snapshot);
                    return Ok(hit);''', 1)
    replace('            if let Some(reason) = failure {\n                return Err(reason);', '''
            if let Some(reason) = failure {
                let snapshot = observe_s05_cache(&state, &key, limits, "failure", None);
                drop(state);
                emit_s05_cache(snapshot);
                return Err(reason);''')
    return source + '\n' + probe


def instrument():
    require((ROOT / '.git').is_file(), 'instrument a disposable worktree')
    require(not subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates'],
        cwd=ROOT), 'instrument only clean runtime sources')
    path = ROOT / POOL
    path.write_text(overlay(path.read_text(), (ROOT / PROBE).read_text()))


def validate_snapshots(rows):
    require(bool(rows), 'cache observations missing')
    for row in rows:
        require(row['truncated'] is False, 'cache observation truncated')
        require(row['entry_count'] == len(row['entries']), 'cache entries missing')
        require(row['bytes'] == sum(entry['charge'] for entry in row['entries']),
                'cache reservation accounting differs')
        require(row['scope_count'] == sum(entry['network'] is not None for entry in row['entries']),
                'cache scope index differs')
        if row['event'] == 'publish':
            require(row['request_in_flight'] is False, 'publication retained its flight')
        else:
            require(row['cached'] is True or row['event'] == 'failure',
                    'cache read attribution missing')
            if row['cached']:
                require(sum(entry['selected'] is True for entry in row['entries']) == 1,
                        'selected cached answer missing or ambiguous')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instrument', action='store_true')
    parser.add_argument('--snapshots', type=Path)
    args = parser.parse_args()
    if args.instrument:
        require(args.snapshots is None, 'choose instrumentation or validation')
        instrument()
    else:
        require(args.snapshots is not None, 'supply a snapshot file')
        validate_snapshots([json.loads(line) for line in args.snapshots.read_text().splitlines()])


if __name__ == '__main__':
    main()
