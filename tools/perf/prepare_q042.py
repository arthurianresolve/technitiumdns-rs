#!/usr/bin/env python3
"""Prepare and check a private Q042 paired run without starting any traffic."""

import argparse
import json
from pathlib import Path
import re
import sys

import record_environment as recorder
import q042_builds as recipes
import q042_profile as profile
from q042_results import summarize
from verify_performance_campaign import DEFAULT_PLAN, require, verify


def digest(value):
    return recorder.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def template(comparison=None, *, comparative=None):
    """Never infer deployment identities or service budgets from local diagnostics."""
    inputs = {
        'target_hardware': dict.fromkeys(('host_id', 'kernel', 'nic', 'driver', 'queue_layout',
                                          'cpu_affinity', 'power_policy')),
        'independent_traffic_observer': dict.fromkeys(('generator_host_id', 'observer_host_id',
                                                      'generator_sha256', 'observer_sha256')),
        'service_limits': dict.fromkeys(('low_qps', 'target_qps', 'overload_qps', 'min_goodput_qps',
                                         'max_loss_ppm', 'max_p99_us', 'max_cpu_ns_per_reply',
                                         'max_rss_bytes', 'max_recovery_ms')),
        'workload_sha256': None,
        'configuration_sha256': None,
    }
    if comparative:
        inputs['comparative'] = dict(comparison=comparative, reserved=False, reservation_sha256=None)
        if comparative == 'build':
            inputs['comparative'].update(baseline_recipe=None, candidate_recipe=None)
        del inputs['independent_traffic_observer']
        inputs['traffic_generator'] = dict(generator_host_id=None, generator_sha256=None)
        inputs['service_limits'] = read(DEFAULT_PLAN)['comparative_profile']['engineering_defaults']
    elif comparison:
        proposal = read(DEFAULT_PLAN)['reference_profile']
        inputs['reference'] = profile.reference_fields(comparison, proposal)
        inputs['service_limits'] = profile.reference_limits(proposal)
    else:
        inputs['deployment'] = dict(reserved=False, production_equivalent=False, approval_sha256=None)
    return inputs


def read(path):
    return decode(path.read_bytes())


def decode(data):
    """Parse exactly the bytes whose digest is retained with a run."""
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, f'duplicate key {key}')
            result[key] = value
        return result
    def reject_constant(value):
        raise ValueError(f'non-finite number {value}')

    return json.loads(data, object_pairs_hook=unique, parse_constant=reject_constant)


def check_inputs(inputs):
    require(isinstance(inputs, dict), 'invalid inputs')
    comparative = 'comparative' in inputs
    comparison = None
    if comparative:
        require(isinstance(inputs['comparative'], dict), 'incomplete comparative')
        comparison = inputs['comparative'].get('comparison')
        require(comparison in ('technitium', 'acceleration', 'build'), 'unknown comparative baseline')
    required = template('technitium' if 'reference' in inputs else None, comparative=comparison)
    require(inputs.keys() == required.keys(), 'qualification fields differ')
    for section, fields in required.items():
        if fields is not None:
            require(isinstance(inputs[section], dict) and inputs[section].keys() == fields.keys(),
                    f'incomplete {section}')
    host = inputs['target_hardware']
    traffic = inputs['traffic_generator' if comparative else 'independent_traffic_observer']
    details = inputs.get('comparative') or inputs.get('reference') or inputs['deployment']
    for name, value in (inputs | host | traffic | details).items():
        if name.endswith('_sha256'):
            require(isinstance(value, str) and value != '0' * 64 and re.fullmatch('[0-9a-f]{64}', value), f'invalid {name}')
    identities = host | traffic
    external = ('generator_host_id',) if comparative else ('generator_host_id', 'observer_host_id')
    for name in ('host_id', 'kernel', 'nic', 'driver', 'queue_layout', 'power_policy', *external):
        value = identities[name]
        require(isinstance(value, str) and value.strip() and value == value.strip(), f'missing {name}')
    require(host['nic'].casefold() not in ('lo', 'loopback') and host['driver'].casefold() != 'loopback', 'loopback cannot identify a target NIC')
    require(all(host['host_id'].casefold() != traffic[key].casefold() for key in external),
            'traffic generation and observation must be independent of the target')
    if not comparative:
        require(traffic['generator_host_id'].casefold() != traffic['observer_host_id'].casefold()
                or traffic['generator_sha256'] != traffic['observer_sha256'],
                'generator and observer need distinct identities')
    cpus = host['cpu_affinity']
    require(isinstance(cpus, list) and cpus and all(type(cpu) is int and cpu >= 0 for cpu in cpus)
            and sorted(set(cpus)) == cpus, 'invalid CPU affinity')
    limits = inputs['service_limits']
    for name, value in limits.items():
        require(type(value) is int and (0 <= value < 1_000_000 if name == 'max_loss_ppm' else value > 0),
                f'invalid {name}')
    require(limits['low_qps'] < limits['target_qps'] < limits['overload_qps'], 'inconsistent workload rates')
    if comparative:
        if comparison == 'build':
            names = (details['baseline_recipe'], details['candidate_recipe'])
            require(all(isinstance(name, str) and name in recipes.RECIPES for name in names)
                    and names[0] != names[1], 'two distinct named build recipes required')
        require(details['reserved'] is True, 'reserved comparative host required')
        require(limits['low_qps'] < limits['warm_qps'] < limits['overload_qps']
                and limits['max_cpu_percent'] <= 100 and limits['max_loss_ppm'] == 0,
                'inconsistent comparative limits')
    else:
        if 'deployment' in inputs:
            require(details['reserved'] is True and details['production_equivalent'] is True,
                    'reserved production-equivalent host required')
        require(limits['min_goodput_qps'] <= limits['target_qps'], 'inconsistent workload rates')


def machine_identity(env, host, role):
    require(env['os_release'] == host['kernel'] and digest(env['process_affinity']) == digest(host['cpu_affinity'])
            and env['cpu_model'] and env['architecture'], f'{role} target environment differs')
    return {k: env[k] for k in ('os', 'architecture', 'cpu_model', 'logical_cpu_count', 'cpu_policies', 'cgroup_limits')}


def record_original(folder, scope='reference-platform'):
    """Hash the complete reference host separately from the Rust environment."""
    data = dict(scope=scope, environment=recorder.host_environment(),
                build=profile.original_identity(folder / 'baseline'))
    write_new(folder / 'baseline.json', dict(data, environment_id=digest(data)))


def build_identity(folder, role, host, scope='target-host-qualification', original=False, recipe=None):
    """Bind the recorded release build to its on-disk daemon before each run."""
    record = read(folder / f'{role}.json')
    identity = record.pop('environment_id')
    require(identity == digest(record), f'{role} environment digest changed')
    if original:
        build = profile.original_identity(folder / role)
        require(record['scope'] == scope and build == record['build'], 'original host changed')
        return (dict(commit=build['commit'], environment_id=identity, daemon_sha256=digest(build)),
                None, machine_identity(record['environment'], host, role))
    require(record['schema'] == recorder.SCHEMA and record['scope'] == scope,
            f'{role} needs a target environment')
    source, build, env = record['source'], record['build'], record['environment']
    require(source['dirty']['clean'] is True and source['dirty']['path_count'] == 0 and
            source['dirty']['path_list_sha256'] == recorder.sha256(b'') and
            all(re.fullmatch('[0-9a-f]{40}', source[k]) for k in ('commit', 'crates_tree', 'vendor_tree')),
            f'{role} needs a clean pinned source')
    require(build['toolchain'].startswith('rustc 1.99.1 ') and build['cargo'].startswith('cargo 1.99.1 ')
            and re.fullmatch('[0-9a-f]{64}', build['cargo_lock_sha256']),
            f'{role} needs a locked release build')
    settings = {k: build[k] for k in ('toolchain', 'cargo', 'rustflags', 'cargo_lock_sha256')}
    if recipe is None:
        require(build['profile'] == 'release' and
                any(cmd.split()[:3] == ['cargo', '+1.99.1', 'build'] and '--locked' in cmd.split()
                    and '--release' in cmd.split() for cmd in build['commands']),
                f'{role} needs a locked release build')
        settings.update(profile=build['profile'], commands=build['commands'])
    else:
        require(scope == 'comparative-benchmark' and build['rustflags'] == ''
                and build['profile'] == recipes.RECIPES[recipe][0]
                and build['commands'] == [' '.join(recipes.command(recipe))],
                f'{role} build recipe differs')
        settings.update(source={k: source[k] for k in ('commit', 'crates_tree', 'vendor_tree')},
                        jobs=build.get('cargo_build_jobs'))
    binary = folder / role
    daemon = build['artifacts']['daemon']
    require(binary.stat().st_size == daemon['size_bytes'] > 0 and
            recorder.digest_file(binary) == daemon['sha256'], f'{role} daemon differs')
    machine = machine_identity(env, host, role)
    return dict(commit=source['commit'], environment_id=identity, daemon_sha256=daemon['sha256']), settings, machine


def prepare(folder):
    """Freeze a reproducible plan. A matching plan only establishes readiness."""
    plan = read(DEFAULT_PLAN)
    verify(plan)
    inputs = read(folder / 'inputs.json')
    check_inputs(inputs)
    reference = inputs.get('reference')
    comparative = inputs.get('comparative')
    artifacts = {'configuration': inputs, 'workload': inputs}
    gate = plan['acceptance_gate']
    if comparative:
        level = 'comparative'
        schedule = profile.protocol(plan, comparative['comparison'], comparative=True)
        scope = schedule['scope']
        artifacts['reservation'] = comparative
        gate = dict(gate, require_absolute_service_limits=False, require_engineering_limits=True,
                    require_independent_traffic_accounting=False, require_generator_reply_correlation=True)
    elif reference:
        level = 'reference'
        schedule = profile.protocol(plan, reference['comparison'])
        scope = 'reference-platform'
        artifacts['approval'] = reference
    else:
        level = 'deployment'
        schedule = plan['target_run_protocol']
        scope = 'target-host-qualification'
        artifacts['approval'] = inputs['deployment']
    original = schedule.get('comparison') == 'technitium'
    host = inputs['target_hardware']
    declared = comparative or {}
    baseline, settings, machine = build_identity(folder, 'baseline', host, scope, original,
                                                  recipe=declared.get('baseline_recipe'))
    candidate, other_settings, other_machine = build_identity(folder, 'candidate', host, scope,
                                                             recipe=declared.get('candidate_recipe'))
    require((original or digest(settings) == digest(other_settings)) and digest(machine) == digest(other_machine),
            'unmatched build or host settings')
    if reference:
        profile.check_reference(inputs, plan, machine)
    if comparative:
        count = machine['logical_cpu_count']
        require(type(count) is int and max(host['cpu_affinity']) < count,
                'comparative CPU allocation differs')
        profile.check_cpu_quota(machine, host['cpu_affinity'])
    for label, owner in artifacts.items():
        path = folder / label
        require(path.is_file() and path.stat().st_size and
                recorder.digest_file(path) == owner[label + '_sha256'], f'{label} differs')
    require(baseline['daemon_sha256'] != candidate['daemon_sha256'], 'same executable in both roles')
    builds = dict(baseline=baseline, candidate=candidate)
    recovery = next(phase for phase in schedule['phases'] if phase['name'] == 'recovery')
    require(inputs['service_limits']['max_recovery_ms'] <= recovery['seconds'] * 1000,
            'recovery budget exceeds the observation window')
    runs = []
    for pair, first in enumerate(schedule['first_in_pair'], 1):
        for role in (first, 'candidate' if first == 'baseline' else 'baseline'):
            runs.append(dict(pair=pair, role=role, daemon_sha256=builds[role]['daemon_sha256']))
    frozen = dict(schema='technitiumdns-rs.q042-preflight.v3', level=level, inputs=inputs, matched_builds=builds,
                  protocol=schedule, acceptance_gate=gate, runs=runs,
                  target_host_campaign='unqualified', target_qualification_credit=0)
    return dict(frozen, plan_id=digest(frozen))


def write_new(path, value):
    with path.open('x', encoding='utf-8') as out:
        json.dump(value, out, indent=2)
        out.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('init', 'record-original', 'freeze', 'check', 'assemble', 'summarize'))
    parser.add_argument('folder', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--reference', choices=('technitium', 'acceleration'),
                       help='init only. Use proposed reference limits on a dedicated host')
    modes.add_argument('--comparative', choices=('technitium', 'acceleration', 'build'),
                       help='init only. Compare five pairs on a reserved host with an external generator')
    parser.add_argument('--plan-id', help='independently retained preflight digest for check, assemble or summarize')
    args = parser.parse_args()
    if args.plan_id is not None and args.action not in ('check', 'assemble', 'summarize'):
        parser.error('--plan-id requires check, assemble or summarize')
    if (args.reference or args.comparative) and args.action != 'init':
        parser.error('--reference and --comparative are only valid for init')
    folder = args.folder
    try:
        if args.action == 'init':
            folder.mkdir(mode=0o700, parents=True)
            write_new(folder / 'inputs.json', template(args.reference, comparative=args.comparative))
            return 0
        if args.action == 'record-original':
            inputs = read(folder / 'inputs.json')
            require(inputs.get('comparative', inputs.get('reference', {})).get('comparison') == 'technitium',
                    'original is only valid for Technitium comparisons')
            record_original(folder, 'comparative-benchmark' if 'comparative' in inputs else 'reference-platform')
            return 0
        frozen = prepare(folder)
        path = folder / 'plan.json'
        if args.action == 'freeze':
            write_new(path, frozen)
        else:
            require(digest(read(path)) == digest(frozen), 'frozen plan differs')
            require(args.plan_id == frozen['plan_id'], 'independent frozen plan ID required')
        if args.action in ('assemble', 'summarize'):
            path = folder / 'results.json'
            results = profile.assemble(folder, frozen, decode)
            if args.action == 'summarize':
                require(digest(read(path)) == digest(results), 'independent exports changed')
            report = summarize(frozen, results)
            if args.action == 'assemble':
                write_new(path, results)
            print(json.dumps(report, indent=2))
            return int(bool(report['threshold_failures']))
        print(json.dumps(dict(plan_id=frozen['plan_id'], level=frozen['level'], scheduled_runs=len(frozen['runs']),
                              target_host_campaign='unqualified', target_qualification_credit=0)))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError) as error:
        parser.exit(2, f'Q042 preflight rejected: {error}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
