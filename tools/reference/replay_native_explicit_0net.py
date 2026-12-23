"""Replay the frozen explicit 0NET schedule independently of the historical zero-cap rejection."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

import replay_native_ecs_zero_boundaries as boundary
from compare_policy_lists import require


ROOT = boundary.ROOT


def validate_report(report, *, require_current=True):
    explicit, _ = boundary.load_inputs()
    require(report['case'] == explicit['case'] and report['scenario'] == 'explicit_zero_net',
            'explicit 0NET case identity differs')
    boundary.validate_provenance(report['provenance'], require_current=require_current)
    boundary.validate_explicit(report['result'], explicit, expected_do=True)
    require(len(report['process_ids']) == 1 and type(report['process_ids'][0]) is int and
            report['process_ids'][0] > 0, 'explicit 0NET process identity missing')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    args = parser.parse_args()
    require(Path.cwd().resolve() == ROOT, 'capture from the project root')
    boundary.require_isolated_namespace()
    directory = ROOT / '.reference/native-explicit-0net-runs'
    directory.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='capture.', dir=directory))
    explicit, _ = boundary.load_inputs()
    sys.argv[1] = str(args.daemon)
    result, raw = boundary.capture_scenario(explicit, boundary.scenario(explicit), folder)
    report = dict(case=explicit['case'], scenario='explicit_zero_net',
                  provenance=boundary.provenance(args.daemon), process_ids=[raw['process']],
                  result=dict(explicit_0net=result, wire=boundary.wire_record(raw)))
    validate_report(report)
    output = folder / 'comparison.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(output)


if __name__ == '__main__':
    main()
