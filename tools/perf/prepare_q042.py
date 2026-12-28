#!/usr/bin/env python3
"""Prepare and check a private Q042 paired run without starting any traffic."""

import argparse
import json
from pathlib import Path
import re
import sys

import record_environment as recorder
from q042_results import summarize
from verify_performance_campaign import DEFAULT_PLAN, require, verify


def digest(value):
    return recorder.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def template():
    """Never infer deployment identities or service budgets from local diagnostics."""
    return {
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


def check_inputs(inputs):
    required = template()
    require(isinstance(inputs, dict) and inputs.keys() == required.keys(), 'deployment fields differ')
    for section, fields in required.items():
        if fields is not None:
            require(isinstance(inputs[section], dict) and inputs[section].keys() == fields.keys(),
                    f'incomplete {section}')
    host = inputs['target_hardware']
    traffic = inputs['independent_traffic_observer']
    for name, value in (inputs | host | traffic).items():
        if name.endswith('_sha256'):
            require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), f'invalid {name}')
    identities = host | traffic
    for name in ('host_id', 'kernel', 'nic', 'driver', 'queue_layout', 'power_policy',
                 'generator_host_id', 'observer_host_id'):
        value = identities[name]
        require(isinstance(value, str) and value.strip() and value == value.strip(), f'missing {name}')
    require(host['nic'] != 'lo' and host['driver'] != 'loopback', 'loopback cannot identify a target NIC')
    require(host['host_id'].casefold() not in (traffic['generator_host_id'].casefold(),
                                               traffic['observer_host_id'].casefold()),
            'traffic generation and observation must be independent of the target')
    cpus = host['cpu_affinity']
    require(isinstance(cpus, list) and cpus and all(type(cpu) is int and cpu >= 0 for cpu in cpus)
            and sorted(set(cpus)) == cpus, 'invalid CPU affinity')
    limits = inputs['service_limits']
    for name, value in limits.items():
        require(type(value) is int and (0 <= value < 1_000_000 if name == 'max_loss_ppm' else value > 0),
                f'invalid {name}')
    require(limits['low_qps'] < limits['target_qps'] < limits['overload_qps'] and
            limits['min_goodput_qps'] <= limits['target_qps'], 'inconsistent workload rates')


def build_identity(folder, role, host):
    """Bind the recorded release build to its on-disk daemon before each run."""
    record = json.loads((folder / f'{role}.json').read_bytes())
    identity = record.pop('environment_id')
    require(identity == digest(record), f'{role} environment digest changed')
    require(record['schema'] == recorder.SCHEMA and record['scope'] == 'target-host-qualification',
            f'{role} needs a target environment')
    source, build, env = record['source'], record['build'], record['environment']
    require(source['dirty']['clean'] is True and source['dirty']['path_count'] == 0 and
            source['dirty']['path_list_sha256'] == recorder.sha256(b'') and
            all(re.fullmatch('[0-9a-f]{40}', source[k]) for k in ('commit', 'crates_tree', 'vendor_tree')),
            f'{role} needs a clean pinned source')
    require(build['profile'] == 'release' and build['toolchain'].startswith('rustc 1.99.1 ') and
            build['cargo'].startswith('cargo 1.99.1 ') and re.fullmatch('[0-9a-f]{64}', build['cargo_lock_sha256']) and
            any(cmd.split()[:3] == ['cargo', '+1.99.1', 'build'] and '--locked' in cmd.split()
                and '--release' in cmd.split() for cmd in build['commands']),
            f'{role} needs a locked release build')
    require(env['os_release'] == host['kernel'] and digest(env['process_affinity']) == digest(host['cpu_affinity'])
            and env['cpu_model'] and env['architecture'], f'{role} target environment differs')
    binary = folder / role
    daemon = build['artifacts']['daemon']
    require(binary.stat().st_size == daemon['size_bytes'] > 0 and
            recorder.digest_file(binary) == daemon['sha256'], f'{role} daemon differs')
    settings = {k: build[k] for k in ('profile', 'commands', 'toolchain', 'cargo', 'rustflags', 'cargo_lock_sha256')}
    machine = {k: env[k] for k in ('os', 'architecture', 'cpu_model', 'logical_cpu_count', 'cpu_policies', 'cgroup_limits')}
    return dict(commit=source['commit'], environment_id=identity, daemon_sha256=daemon['sha256']), settings, machine


def prepare(folder):
    """Freeze a reproducible plan. A matching plan only establishes readiness."""
    plan = json.loads(DEFAULT_PLAN.read_bytes())
    verify(plan)
    inputs = json.loads((folder / 'inputs.json').read_bytes())
    check_inputs(inputs)
    baseline, settings, machine = build_identity(folder, 'baseline', inputs['target_hardware'])
    candidate, other_settings, other_machine = build_identity(folder, 'candidate', inputs['target_hardware'])
    require(digest(settings) == digest(other_settings) and digest(machine) == digest(other_machine), 'unmatched build or host settings')
    require(baseline['daemon_sha256'] != candidate['daemon_sha256'], 'same executable in both roles')
    builds = dict(baseline=baseline, candidate=candidate)
    schedule = plan['target_run_protocol']
    recovery = next(phase for phase in schedule['phases'] if phase['name'] == 'recovery')
    require(inputs['service_limits']['max_recovery_ms'] <= recovery['seconds'] * 1000,
            'recovery budget exceeds the observation window')
    runs = []
    for pair, first in enumerate(schedule['first_in_pair'], 1):
        for role in (first, 'candidate' if first == 'baseline' else 'baseline'):
            runs.append(dict(pair=pair, role=role, daemon_sha256=builds[role]['daemon_sha256']))
    frozen = dict(schema='technitiumdns-rs.q042-preflight.v1', inputs=inputs, matched_builds=builds,
                  protocol=schedule, acceptance_gate=plan['acceptance_gate'], runs=runs,
                  target_host_campaign='unqualified', target_qualification_credit=0)
    return dict(frozen, plan_id=digest(frozen))


def write_new(path, value):
    with path.open('x', encoding='utf-8') as out:
        json.dump(value, out, indent=2)
        out.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('init', 'freeze', 'check', 'summarize'))
    parser.add_argument('folder', type=Path)
    args = parser.parse_args()
    folder = args.folder
    try:
        if args.action == 'init':
            folder.mkdir(mode=0o700, parents=True)
            write_new(folder / 'inputs.json', template())
            return 0
        frozen = prepare(folder)
        path = folder / 'plan.json'
        if args.action == 'freeze':
            write_new(path, frozen)
        else:
            require(digest(json.loads(path.read_bytes())) == digest(frozen), 'frozen plan differs')
        if args.action == 'summarize':
            report = summarize(frozen, json.loads((folder / 'results.json').read_bytes()))
            print(json.dumps(report, indent=2))
            return int(bool(report['threshold_failures']))
        print(json.dumps(dict(plan_id=frozen['plan_id'], scheduled_runs=len(frozen['runs']),
                              target_host_campaign='unqualified', target_qualification_credit=0)))
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f'Q042 preflight rejected: {error}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
