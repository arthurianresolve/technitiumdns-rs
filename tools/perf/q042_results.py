"""Screen paired S15-IO-001 summaries offline. Independent review remains separate."""

from fractions import Fraction
from statistics import median

from verify_performance_campaign import require
from q042_profile import observed_phase


def check_phase(row, workload, phase, limits, accounting):
    """Check independent traffic accounting before computing any performance ratios."""
    name = phase['name']
    label = f'{workload}/{name}'
    require(row['workload'] == workload and row['phase'] == name, f'{label} missing or out of order')
    for key in ('sent', 'received', 'lost', 'matched', 'duplicates', 'nic_drops', 'p99_us', 'cpu_ns', 'rss_bytes'):
        require(type(row[key]) is int and row[key] >= 0, f'{label} invalid {key}')
    sent, received, lost = row['sent'], row['received'], row['lost']
    require(sent == limits[phase['rate']] * phase['seconds'] and sent == received + lost,
            f'{label} offered load or loss differs')
    # A saturated observer can make a healthy adapter appear to drop traffic.
    # Retain the loss and disqualify that comparison instead of subtracting it.
    attribution = row.get('loss_by_stage')
    require(isinstance(attribution, dict) and attribution.keys() == set(accounting['stages'])
            and all(type(n) is int and n >= 0 for n in attribution.values())
            and sum(attribution.values()) == lost, f'{label} loss attribution differs')
    require(received == row['matched'] > 0 and row['duplicates'] == 0,
            f'{label} replies failed correlation')
    require(row['rss_bytes'] > 0 and row['p99_us'] > 0 and row['cpu_ns'] > 0, f'{label} missing cost')
    if workload.startswith('warm-'):
        require(type(row['peer_delta']) is int and row['peer_delta'] == 0, f'{label} reached upstream')
    if name == 'recovery':
        require(type(row['recovery_ms']) is int and 0 <= row['recovery_ms'] <= phase['seconds'] * 1000
                and row['post_load_lookup'] is True, f'{label} recovery not observed')
    return dict(goodput=Fraction(received, phase['seconds']), cpu=Fraction(row['cpu_ns'], received),
                p99=Fraction(row['p99_us']), lost=lost)


def summarize(plan, results):
    """Compute each workload's paired medians and exact sign intervals, retaining every failure."""
    require(results['plan_id'] == plan['plan_id'], 'results belong to another plan')
    protocol, limits, gate = plan['protocol'], plan['inputs']['service_limits'], plan['acceptance_gate']
    accounting = protocol['loss_accounting']
    workloads, phases = protocol['workloads'], protocol['phases']
    reference = plan['inputs'].get('reference')
    parity = reference and reference['comparison'] == 'technitium'
    expected = [(workload, dict(phase, rate=protocol['warm_target_rate'])
                 if reference and workload.startswith('warm-') and phase['name'] == 'target' else phase)
                for workload in workloads for phase in phases]
    observations = []
    pairs = {}
    failures = []
    losses = []
    require(isinstance(results['runs'], list) and len(results['runs']) == len(plan['runs']), 'incomplete paired series')
    for run, scheduled in zip(results['runs'], plan['runs'], strict=True):
        require(type(run['pair']) is int and all(run[k] == v for k, v in scheduled.items()),
                'pair order or executable differs')
        role = scheduled['role']
        require(isinstance(run['rows'], list) and len(run['rows']) == len(expected), 'incomplete workload phases')
        samples = {}
        for row, (workload, phase) in zip(run['rows'], expected, strict=True):
            name = phase['name']
            sample = check_phase(row, workload, phase, limits, accounting)
            samples[workload, name] = sample
            label = f"pair {run['pair']} {role} {workload}/{name}"
            if row['lost'] or row['nic_drops']:
                losses.append(dict(pair=run['pair'], role=role, workload=workload, phase=name,
                                   lost=row['lost'], loss_by_stage=row['loss_by_stage'], nic_drops=row['nic_drops']))
            if row['loss_by_stage']['observer'] > accounting['maximum_observer_loss']:
                failures.append(f'{label} observer loss')
            cpus = len(plan['inputs']['target_hardware']['cpu_affinity'])
            observed = observed_phase(row, name, phase['seconds'], cpus, limits.get('cache_entries'), label)
            observations.append(dict(label=label, **observed))
            if reference:
                if row['nic_drops'] and name in ('low', 'target', 'recovery'):
                    failures.append(f'{label} NIC drops')
                if parity and role == 'baseline':
                    continue  # An upstream limit miss cannot approve or disqualify the candidate.
                if name in ('low', 'target', 'recovery') and (
                        100 * row['cpu_ns'] > limits['max_cpu_percent'] * cpus * phase['seconds'] * 10**9):
                    failures.append(f'{label} CPU')
                if workload.startswith('warm-') and name in ('low', 'recovery') and sample['p99'] > limits['max_p99_us']:
                    failures.append(f'{label} p99')
            if row['rss_bytes'] > limits['max_rss_bytes']:
                failures.append(f'{label} RSS')
            if name in ('low', 'target', 'recovery'):
                if row['lost'] * 1_000_000 > limits['max_loss_ppm'] * row['sent']:
                    failures.append(f'{label} loss')
            if not reference and name in ('low', 'target'):
                if sample['p99'] > limits['max_p99_us']:
                    failures.append(f'{label} p99')
                if sample['cpu'] > limits['max_cpu_ns_per_reply']:
                    failures.append(f'{label} CPU')
            minimum = limits['warm_qps'] if reference and workload.startswith('warm-') else limits['min_goodput_qps']
            if name == 'target' and sample['goodput'] < minimum:
                failures.append(f'{label} goodput')
            if name == 'recovery' and row['recovery_ms'] > limits['max_recovery_ms']:
                failures.append(f'{label} time')
        pairs.setdefault(run['pair'], {})[role] = samples

    summary = {}
    lower, upper = protocol['uncertainty']['one_based_order_statistics']
    for workload in workloads:
        ratios = {'goodput': [], 'p99': [], 'cpu': []}
        for number, pair in pairs.items():
            baseline, candidate = pair['baseline'], pair['candidate']
            for phase in phases:
                key = workload, phase['name']
                if candidate[key]['lost'] - baseline[key]['lost'] > gate['additional_loss_allowed_per_pair']:
                    failures.append(f'pair {number} {workload}/{key[1]} additional loss')
            for metric in ratios:
                key = workload, 'overload' if metric == 'goodput' else 'low'
                ratios[metric].append(candidate[key][metric] / baseline[key][metric])
        summary[workload] = {}
        for metric, samples in ratios.items():
            ordered = sorted(samples)
            change = (median(ordered) - 1) * 100
            if metric == 'goodput':
                missed = change < gate['minimum_paired_throughput_improvement_percent']
            else:
                missed = change > gate[f'maximum_low_load_{metric}_regression_percent']
            if missed and not parity:
                failures.append(f'{workload} paired {metric}')
            summary[workload][metric] = dict(median_change_percent=float(change),
                                             ratios=[float(r) for r in samples],
                                             ratio_interval=[float(ordered[lower - 1]), float(ordered[upper - 1])])
    return dict(plan_id=plan['plan_id'], workloads=summary, loss_events=losses, threshold_failures=failures,
                level='reference' if reference else 'deployment', observations=observations,
                assessment='thresholds-missed' if failures else 'pending-independent-review',
                target_host_campaign='unqualified', target_qualification_credit=0)
