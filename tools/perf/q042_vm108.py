"""Estimate VM108 pilot rates from the two pinned, paired Q042 daemon replays."""

import json
from pathlib import Path
from statistics import median

from q042.schedule import COLUMNS, SCOPES
from verify_performance_campaign import (
    DEFAULT_PLAN, REPLAY_REPORTS, REPLAYS, ROOT, read_reports, require, verify_series,
)


def pilot_rate(slowest_median):
    """Leave at least half the observed rate unused and round down to a 1–2–5 step."""
    ceiling = slowest_median // 2
    require(ceiling >= 1, 'no positive pilot rate has sufficient headroom')
    step = 10 ** (len(str(ceiling)) - 1)
    return max(multiplier * step for multiplier in (1, 2, 5) if multiplier * step <= ceiling)


def paired_rates(report):
    """Keep implementations and workloads separate, excluding experimental socket modes."""
    verify_series(report)
    runs = report['diagnostic']['runs']
    result = {}
    for actor in ('technitium', 'stock'):
        result[actor] = {}
        for phase in SCOPES:
            samples = [dict(zip(COLUMNS, run['samples'][phase], strict=True))
                       for run in runs if run['actor'] == actor]
            rates = [s['replies'] * 10**9 // s['elapsed_ns'] for s in samples]
            result[actor][phase] = dict(min_qps=min(rates), median_qps=median(rates),
                                        max_qps=max(rates), worst_p99_us=max(s['p99_us'] for s in samples))
    return result


def estimate():
    """Summarize historical observations without binding or approving a target plan."""
    evidence = json.loads(DEFAULT_PLAN.read_bytes())['historical_shared_host_campaign']['evidence']
    observed = {}
    for commit, (digest, _) in REPLAYS.items():
        folder = Path('evidence/s15') / f'q042-{commit[:8]}'
        reports = read_reports(ROOT, evidence, folder, REPLAY_REPORTS, digest)
        report = reports['summary.json']
        require(report['manifest']['commit'] == commit, 'unexpected pilot calibration revision')
        observed[commit] = paired_rates(report)
    rates = {phase: pilot_rate(min(actor[phase]['median_qps']
                                   for series in observed.values() for actor in series.values()))
             for phase in SCOPES}
    expected = {}
    for phase, kinds in SCOPES.items():
        offered = 60 * rates[phase]
        cycles, remainder = divmod(offered, len(kinds))
        misses = cycles * kinds.count('cold') + kinds[:remainder].count('cold')
        expected[phase] = dict(offered=offered, correct_replies=offered, upstream_queries=misses)
    return dict(case='S15-IO-001', scope='shared-host-loopback-pilot', target_credit=0,
                suggested_qps=rates, expected_60s=expected, historical=observed)


if __name__ == '__main__':
    print(json.dumps(estimate(), indent=2))
