"""Q042 reference platform. Deployment inputs remain independently specified."""

import json

import record_environment as recorder
from verify_performance_campaign import DEFAULT_PLAN, ROOT, require


def reference_fields(comparison):
    profile = json.loads(DEFAULT_PLAN.read_bytes())['reference_profile']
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
    require(machine['logical_cpu_count'] == declared['logical_cpus']
            and declared['logical_cpus'] >= declared['physical_cores']
            and len(cpus) >= profile['minimum_hardware']['logical_cpus']
            and max(cpus) < declared['logical_cpus'], 'reference CPU allocation differs')
    limits = inputs['service_limits']
    for key, value in reference_limits(profile).items():
        require(value is None or value == limits[key], f'reference limit differs: {key}')
    require(limits['overload_qps'] > limits['warm_qps'], 'overload must exceed warm target')


def protocol(plan, comparison):
    """Keep 12 alternating pairs and the sign interval from the deployment protocol."""
    schedule = plan['target_run_protocol']
    limits = plan['reference_profile']['limits']
    phases = [dict(p, seconds=limits['sustained_seconds']) if p['name'] == 'target' else p
              for p in schedule['phases']]
    return dict(schedule, scope='dedicated reference platform', comparison=comparison,
                phases=phases, warm_target_rate='warm_qps')


def original_identity(directory):
    """Bind the host executable, managed code, runtime configuration and all S00 assemblies."""
    pins = json.loads((ROOT / 'evidence/s00/current/rebuild.json').read_bytes())
    for name, expected in pins['assembly_sha256'].items():
        require(recorder.digest_file(directory / (name + '.dll')) == expected, f'{name} differs from S00')
    require(not (directory / 'Microsoft.Bcl.Cryptography.dll').exists(), 'unexpected reference dependency')
    files = sorted(p for p in directory.iterdir() if p.suffix in ('.json', '.dll', '.so') or p.name == 'DnsServerApp')
    require(all((directory / f'DnsServerApp{suffix}').is_file()
                for suffix in ('', '.dll', '.deps.json', '.runtimeconfig.json')), 'incomplete original host')
    return dict(commit=pins['source']['DnsServer']['commit'], sdk=pins['sdk'],
                files={p.name:recorder.digest_file(p) for p in files})


def reference_phase(row, phase, seconds, cpus, label):
    """Reconstruct exact percentiles from an independent histogram and reconcile counts."""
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
    require(type(row['observer_queries']) is int and row['observer_queries'] == row['sent']
            and type(row['generator_drops']) is int and row['generator_drops'] == 0,
            f'{label} independent traffic differs')
    if row['workload'] in ('mixed', 'cold-distinct'):
        require(type(row['peer_delta']) is int and row['peer_delta'] > 0, f'{label} missing cold work')
    if phase == 'recovery':
        require(row['cleanup_complete'] is True, f'{label} missing zero-load cleanup')
    allocated = cpus * seconds * 1_000_000_000
    require(row['cpu_ns'] <= allocated, f'{label} CPU exceeds allocation')
    return dict(**percentiles, cpu_percent=100 * row['cpu_ns'] / allocated,
                goodput_qps=row['matched'] / seconds, peak_rss_bytes=row['rss_bytes'])
