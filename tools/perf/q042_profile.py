"""Define Q042 schedules and reconcile exports for each measurement method."""

import json

import record_environment as recorder
from verify_performance_campaign import ROOT, require


def reference_fields(comparison, profile):
    return dict(comparison=comparison, dedicated=False, approval_sha256=None,
                **dict.fromkeys(profile['minimum_hardware']))


def reference_limits(profile):
    """Leave traffic shaping to the lab. Do not copy these values into deployment."""
    limits = profile['limits']
    return dict(low_qps=None, overload_qps=None, target_qps=limits['mixed_qps'],
                min_goodput_qps=limits['mixed_qps'], warm_qps=limits['warm_qps'],
                max_loss_ppm=limits['max_loss_ppm'], max_p99_us=limits['low_p99_us'],
                max_cpu_percent=limits['max_cpu_percent'], max_rss_bytes=limits['peak_rss_mib'] * 2**20,
                max_recovery_ms=limits['recovery_ms'], cache_entries=limits['cache_entries'])


def check_reference(inputs, plan, machine):
    profile = plan['reference_profile']
    declared = inputs['reference']
    require(declared['comparison'] in ('technitium', 'acceleration'), 'reference comparison differs')
    require(declared['dedicated'] is True, 'dedicated reference host required')
    for key, minimum in profile['minimum_hardware'].items():
        require(type(declared[key]) is int and declared[key] >= minimum, f'insufficient {key}')
    cpus = inputs['target_hardware']['cpu_affinity']
    require(type(machine['logical_cpu_count']) is int
            and machine['logical_cpu_count'] == declared['logical_cpus']
            and declared['logical_cpus'] >= declared['physical_cores']
            and len(cpus) >= profile['minimum_hardware']['logical_cpus']
            and max(cpus) < declared['logical_cpus'], 'reference CPU allocation differs')
    limits = inputs['service_limits']
    for key, value in reference_limits(profile).items():
        require(value is None or value == limits[key], f'reference limit differs: {key}')
    require(limits['overload_qps'] > limits['warm_qps'], 'overload must exceed warm target')
    cgroup = machine['cgroup_limits']
    memory = cgroup.get('memory_max_bytes')
    if memory and memory != 'max':
        require(int(memory) >= profile['minimum_hardware']['memory_mib'] * 2**20, 'memory quota too low')
    check_cpu_quota(machine, cpus)


def check_cpu_quota(machine, cpus):
    """Keep the CPU budget consistent with the number of assigned processors."""
    quota = machine['cgroup_limits'].get('cpu_max')
    if quota:
        budget, period = quota.split()
        require(int(period) > 0 and (budget == 'max' or int(budget) >= len(cpus) * int(period)),
                'CPU quota below declared affinity')


def protocol(plan, comparison, *, comparative=False):
    """Share the six workloads, keeping each comparison's duration and uncertainty separate."""
    schedule = plan['target_run_protocol']
    if comparative:
        spec = plan['comparative_profile']
        schedule = dict(schedule, scope=spec['scope'], first_in_pair=spec['first_in_pair'],
                        uncertainty=spec['uncertainty'], traffic_accounting=spec['traffic_accounting'])
        del schedule['loss_accounting']
        seconds = spec['sustained_seconds']
    else:
        schedule = dict(schedule, scope='dedicated reference platform')
        seconds = plan['reference_profile']['limits']['sustained_seconds']
    phases = [dict(p, seconds=seconds) if p['name'] == 'target' else p
              for p in schedule['phases']]
    return dict(schedule, comparison=comparison, phases=phases, warm_target_rate='warm_qps')


def original_identity(directory):
    """Bind the host executable, managed code, runtime configuration and all S00 assemblies."""
    pins = json.loads((ROOT / 'evidence/s00/current/rebuild.json').read_bytes())
    for name, expected in pins['assembly_sha256'].items():
        require(recorder.digest_file(directory / (name + '.dll')) == expected, f'{name} differs from S00')
    # DnsServerApp ships transitive dependencies absent from the diagnostic
    # runner. Bind the release tree, including nested native runtime assets.
    files = sorted(directory.rglob('*'))
    require(all(not p.is_symlink() for p in files), 'linked reference asset')
    require(all((directory / f'DnsServerApp{suffix}').is_file()
                for suffix in ('', '.dll', '.deps.json', '.runtimeconfig.json')), 'incomplete original host')
    return dict(commit=pins['source']['DnsServer']['commit'], sdk=pins['sdk'],
                files={p.relative_to(directory).as_posix(): recorder.digest_file(p) for p in files if p.is_file()})


def observed_phase(row, phase, seconds, cpus, capacity, label, *, comparative=False):
    """Reconstruct exact percentiles and check the counters available for this schedule."""
    hist = row['latency_histogram_us']
    require(isinstance(hist, list) and hist, f'{label} empty histogram')
    total, previous, percentiles = 0, -1, {}
    for bucket in hist:
        require(isinstance(bucket, list) and len(bucket) == 2, f'{label} invalid bucket')
        latency, count = bucket
        require(type(latency) is int and previous < latency and type(count) is int and count > 0,
                f'{label} invalid histogram')
        previous = latency
        total += count
        for p in (50, 95, 99):
            if total * 100 >= p * row['matched']:
                percentiles.setdefault(f'p{p}_us', latency)
    require(total == row['matched'] and percentiles['p99_us'] == row['p99_us'],
            f'{label} latency coverage differs')
    require(type(row['generator_drops']) is int and row['generator_drops'] == 0,
            f'{label} generator drops')
    if not comparative:
        require(type(row['observer_queries']) is int and row['observer_queries'] == row['sent'],
                f'{label} independent traffic differs')
    cold = row['workload'] in ('mixed', 'cold-distinct')
    require(type(row['peer_delta']) is int and (row['peer_delta'] > 0 if cold else row['peer_delta'] == 0),
            f'{label} unexpected upstream work')
    require(type(row['cache_entries']) is int and 0 <= row['cache_entries']
            and (capacity is None or row['cache_entries'] <= capacity),
            f'{label} cache occupancy differs')
    if not comparative and capacity is not None and phase == 'target' and row['workload'].startswith('warm-'):
        require(row['cache_entries'] == capacity, f'{label} warm cache occupancy below budget')
    if phase == 'recovery':
        require(row['cleanup_complete'] is True, f'{label} missing zero-load cleanup')
    allocated = cpus * seconds * 1_000_000_000
    require(row['cpu_ns'] <= allocated, f'{label} CPU exceeds allocation')
    observed = dict(**percentiles, cpu_percent=100 * row['cpu_ns'] / allocated,
                    goodput_qps=row['matched'] / seconds, peak_rss_bytes=row['rss_bytes'])
    if comparative:
        for field in ('cpu_steal_ns', 'other_cpu_ns'):
            require(type(row[field]) is int and 0 <= row[field] <= allocated, f'{label} invalid {field}')
            observed[field] = row[field]
    return observed


EXPORT_FIELDS = {
    'generator': ('sent', 'generator_drops'),
    'observer': ('observer_queries', 'received', 'matched', 'lost', 'duplicates', 'loss_by_stage',
                 'latency_histogram_us', 'p99_us', 'peer_delta'),
    'host': ('nic_drops', 'cpu_ns', 'rss_bytes', 'cache_entries'),
}

COMPARATIVE_FIELDS = {
    'generator': ('sent', 'generator_drops', 'received', 'matched', 'lost', 'duplicates',
                  'latency_histogram_us', 'p99_us', 'peer_delta'),
    'host': ('cpu_ns', 'rss_bytes', 'cache_entries', 'cpu_steal_ns', 'other_cpu_ns'),
}


def assemble(folder, plan, decode):
    """Join role-specific records by frozen run and phase. Never repair missing observations."""
    comparative = plan['level'] == 'comparative'
    traffic = plan['inputs']['traffic_generator' if comparative else 'independent_traffic_observer']
    fields_by_origin = COMPARATIVE_FIELDS if comparative else EXPORT_FIELDS
    protocol = plan['protocol']
    order = [(workload, phase['name']) for workload in protocol['workloads'] for phase in protocol['phases']]
    exports = folder / 'exports'
    expected_paths = set()
    runs = []
    for scheduled in plan['runs']:
        prefix = f"{scheduled['pair']:02}-{scheduled['role']}"
        rows = [dict(workload=w, phase=p) for w, p in order]
        hashes = {}
        for origin, fields in fields_by_origin.items():
            path = exports / f'{prefix}-{origin}.json'
            expected_paths.add(path)
            require(path.is_file() and not path.is_symlink(), f'{path.name} must be a regular export')
            data = path.read_bytes()
            hashes[origin] = recorder.sha256(data)
            export = decode(data)
            tool = scheduled['daemon_sha256'] if origin == 'host' else traffic[origin + '_sha256']
            require(isinstance(export, dict) and isinstance(export.get('rows'), list)
                    and len(export['rows']) == len(rows), f'{prefix} {origin} incomplete export')
            observations = export.pop('rows')
            expected = dict(scheduled, plan_id=plan['plan_id'], origin=origin, tool_sha256=tool)
            require(json.dumps(export, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    f'{prefix} {origin} identity differs')
            for row, observation in zip(rows, observations, strict=True):
                keys = ('workload', 'phase', *fields)
                if origin == 'host' and row['phase'] == 'recovery':
                    keys += ('recovery_ms', 'post_load_lookup', 'cleanup_complete')
                require(isinstance(observation, dict) and observation.keys() == set(keys) and
                        all(row[k] == observation[k] for k in ('workload', 'phase')),
                        f'{prefix} {origin} phase differs')
                row.update(observation)
        runs.append(dict(scheduled, rows=rows, export_sha256=hashes))
    require(set(exports.iterdir()) == expected_paths, 'unexpected files in frozen export schedule')
    return dict(plan_id=plan['plan_id'], runs=runs)
