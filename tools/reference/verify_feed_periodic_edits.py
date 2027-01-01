"""Replay explicitly selected periodic-edit publications without reference binaries."""

import argparse
import json
from pathlib import Path
import subprocess

from capture_feed_transitions import MODES
from compare_feed_automatic import expected, validate as validate_legacy
from compare_feed_periodic_edits import oracle, validate_run
from compare_feed_schedule import sha
from compare_policy_lists import require
from verify_feed_schedule import assembly_control

ROOT = Path(__file__).resolve().parents[2]
SOURCE = '23cf44dbb7ccd10f9e5a229abd04176d043955c4'
MANUAL = ROOT / 'evidence/s04/periodic-edit-controls-23cf44db'
PERIODIC = ROOT / 'evidence/s04/periodic-edits-23cf44db'
MANIFEST_SHA256 = 'da6c75968b1a6f2af7262ddb0b7ba985cc3a59bfa82a3aad8761458080bf4c80'
PERIODIC_MANIFEST_SHA256 = 'b8ed4a5cea26bd101c3ac67060027bbb6dc7ff5d0124eb7d4370fc81b0add2ae'


def common_overlap(runs, legacy):
    validate_legacy(legacy)
    prior = {(run['mode'], run['repeat']): run for run in legacy['runs']}
    readbacks = 0
    for row, run in runs:
        older = prior[row['mode'], row['repeat']]
        # The new observer adds one held-response snapshot, without an edit.
        steps = run['steps'][:3] + run['steps'][4:]
        require(len(steps) == len(older['steps']), 'periodic-edit common readback set differs')
        for observed, original, wanted in zip(steps, older['steps'], expected(run['mode'])):
            fields = ('command', 'role', 'allowed', 'cache', 'automatic_refresh_enabled',
                      'global_blocking_enabled', 'canary_configured')
            require(all(observed[key] == original[key] for key in fields),
                    'periodic-edit common original observation differs')
            options = wanted['blocked_options']
            blocked_equal = observed['blocked'] == original['blocked']
            if options:
                blocked_equal = observed['blocked'] in options and original['blocked'] in options
            require(blocked_equal,
                    'periodic-edit common original blocked membership differs')
        for source in ('subject', 'canary'):
            require([r['validators'] for r in run['peer_requests'] if r['source'] == source]
                    == [r['validators'] for r in older['peer_requests'] if r['source'] == source],
                    'periodic-edit common original HTTP sequence differs')
        readbacks += len(steps)
    return dict(legacy_source='915023c8b3f03a7225579d25c4b577a1c44fb685',
                common_settings_readbacks=readbacks,
                disabled_readback='Retains the pre-existing two-state bound during asynchronous reload',
                scope='Common manual overlap observations; the new host keeps the one-hour setting')


def source_inputs_current(folder):
    manifest = json.loads((folder / 'manifest.json').read_bytes())
    return all((ROOT / path).is_file() and sha((ROOT / path).read_bytes()) == digest
               for path, digest in manifest['source_sha256'].items())


def validate_publication(folder, *, trigger, require_current=True):
    require(type(require_current) is bool, 'periodic-edit source qualification mode must be boolean')
    require(trigger in ('manual-control', 'periodic'), 'periodic-edit publication trigger differs')
    manifest_path = folder / 'manifest.json'
    digest = MANIFEST_SHA256 if trigger == 'manual-control' else PERIODIC_MANIFEST_SHA256
    require(sha(manifest_path.read_bytes()) == digest,
            'periodic-edit publication manifest differs')
    manifest = json.loads(manifest_path.read_bytes())
    require(type(manifest['schema']) is int and manifest['schema'] == 1
            and manifest['case'] == 'S04-LISTS-001/original-periodic-edits'
            and manifest['source_commit'] == SOURCE and manifest['trigger'] == trigger,
            'periodic-edit publication source or trigger differs')
    required = {'tools/reference/capture_feed_periodic_edits.py',
                'tools/reference/compare_feed_periodic_edits.py',
                'tools/reference/FeedPeriodic/Program.cs', 'tools/reference/FeedPeriodic/FeedPeriodic.csproj'}
    require(required <= set(manifest['source_sha256']), 'periodic-edit capture inputs missing')
    for path, digest in manifest['source_sha256'].items():
        raw = subprocess.check_output(['git', 'show', SOURCE + ':' + path], cwd=ROOT)
        require(sha(raw) == digest, 'periodic-edit committed capture input differs')
    require(not require_current or source_inputs_current(folder),
            'periodic-edit capture/model input changed after publication')
    host_source = manifest['host_build_source_commit']
    require(host_source == '24721e78cb98f70bd11035c3278d3e3a3fa8a731',
            'periodic-edit original host build producer differs')
    for path in ('tools/reference/FeedPeriodic/Program.cs', 'tools/reference/FeedPeriodic/FeedPeriodic.csproj'):
        raw = subprocess.check_output(['git', 'show', host_source + ':' + path], cwd=ROOT)
        require(sha(raw) == manifest['source_sha256'][path], 'periodic-edit retained original host differs')
    assembly_control(manifest['assembly_control'])
    execution, frozen = manifest['execution'], manifest['frozen']
    require(execution['source_commit'] == frozen['source_commit'] == SOURCE
            and execution['trigger'] == frozen['trigger'] == trigger
            and execution['runner_sha256'] == '6f22680d7b24d1287d6777ed26be047c2e7ec2561c33139bbf03fb2a51424789'
            and frozen['reference_processes'] == 20, 'periodic-edit execution or original image differs')
    require(len(execution['executions']) == len(frozen['observation_sha256']) == 10,
            'periodic-edit execution set differs')
    seen, variants, runs, comparisons = set(), set(), [], []
    for row in execution['executions']:
        key = row['mode'], row['repeat']
        require(row['mode'] in MODES and type(row['repeat']) is int
                and row['repeat'] in (1, 2) and key not in variants, 'periodic-edit variant reused')
        variants.add(key)
        name = f'{row["mode"]}-{row["repeat"]}.json'
        raw = (folder / name).read_bytes()
        require(row['output'] == name and row['sha256'] == frozen['observation_sha256'][name] == sha(raw)
                and row['collector_exit_code'] == 0 and row['comparison_status'] == 'passed',
                'periodic-edit observation or completed execution differs')
        require(row['command'][-2:] == ['--trigger', trigger], 'periodic-edit executed trigger differs')
        run = json.loads(raw)
        comparison = validate_run(run, trigger=trigger, seen=seen)
        require(comparison == row['comparison'], 'periodic-edit independent replay differs')
        runs.append((row, run))
        comparisons.append(comparison)
    require(variants == {(mode, repeat) for mode in MODES for repeat in (1, 2)}
            and len(seen) == 20, 'periodic-edit variants or distinct processes missing')
    legacy = manifest['legacy_comparison']
    path = ROOT / legacy['path']
    require(legacy['path'] == 'evidence/s04/feed-status/original-automatic-915023c8.json'
            and sha(path.read_bytes()) == legacy['sha256'], 'periodic-edit prior original comparison differs')
    result = dict(case=manifest['case'], source_commit=SOURCE, trigger=trigger, observations=10,
                original_processes=20, settings_readbacks=sum(row['readbacks'] for row in comparisons),
                http_requests=sum(row['http_requests'] for row in comparisons),
                independent_review='pending')
    if trigger == 'manual-control':
        return dict(result, hourly_credit=False, hourly_publication='pending separate real periodic trials',
                    common_original_comparison=common_overlap(runs, json.loads(path.read_bytes())))
    controls = periodic_controls(runs, seen, require_current=require_current)
    waits = [run['periodic_wait_ms'] for _, run in runs]
    return dict(result, hourly_credit=True,
                periodic_wait_ms=dict(minimum=min(waits), maximum=max(waits)),
                common_manual_comparison=controls)


def periodic_controls(runs, seen, *, require_current=False):
    """Compare common states while retaining the two different refresh triggers."""
    verify(trigger='manual-control', require_current=require_current)
    manual_pids, readbacks, waiting = set(), 0, 0
    for row, run in runs:
        manual = json.loads((MANUAL / row['output']).read_bytes())
        manual_pids.update(process['pid'] for process in manual['processes'])
        held = run['held_step']
        require(all(step['peer_request_count'] == 2 for step in run['steps'][2:held]),
                'periodic-edit HTTP work occurred before expiry')
        waiting += held - 2
        # Retain the checkpoint and held-response snapshot. Omit only the
        # repeated waiting snapshots when comparing against the short control.
        steps = run['steps'][:3] + run['steps'][held:]
        require(len(steps) == len(manual['steps']), 'periodic-edit common control set differs')
        wanted = oracle(run['mode'], 'manual-control', manual['held_step'])
        for index, (observed, control, expected_step) in enumerate(zip(steps, manual['steps'], wanted)):
            if index == 2:
                require((observed['command'], control['command']) == ('checkpoint', 'refresh'),
                        'periodic-edit distinct trigger commands differ')
            else:
                require(observed['command'] == control['command'], 'periodic-edit common command differs')
            fields = ('role', 'allowed', 'cache', 'automatic_refresh_enabled',
                      'global_blocking_enabled', 'canary_configured')
            require(all(observed[key] == control[key] for key in fields),
                    'periodic-edit common control state differs')
            blocked_equal = observed['blocked'] == control['blocked']
            options = expected_step['blocked_options']
            if options:
                blocked_equal = observed['blocked'] in options and control['blocked'] in options
            require(blocked_equal, 'periodic-edit common control blocked membership differs')
        for source in ('subject', 'canary'):
            require([r['validators'] for r in run['peer_requests'] if r['source'] == source]
                    == [r['validators'] for r in manual['peer_requests'] if r['source'] == source],
                    'periodic-edit common control HTTP sequence differs')
        readbacks += len(steps)
    require(len(manual_pids) == 20 and manual_pids.isdisjoint(seen),
            'periodic-edit hourly processes reused manual controls')
    return dict(source_commit=SOURCE, manual_original_processes=20,
                common_settings_readbacks=readbacks, waiting_readbacks=waiting,
                trigger_difference='Periodic checkpoint waits an unchanged hour; manual control calls refresh',
                disabled_readback='Retains the pre-existing two-state bound during asynchronous reload',
                scope='Common states and per-source validators; repeated waiting snapshots omitted only here')


def verify(folder=None, *, trigger, require_current=True):
    if folder is None:
        folder = PERIODIC if trigger == 'periodic' else MANUAL
    result = validate_publication(folder, trigger=trigger, require_current=require_current)
    require(result == json.loads((folder / 'comparison.json').read_bytes()),
            'periodic-edit published comparison differs')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trigger', required=True, choices=('manual-control', 'periodic'))
    args = parser.parse_args()
    print(json.dumps(verify(trigger=args.trigger), indent=2))
