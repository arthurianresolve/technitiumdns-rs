"""Verify per-copy quiescence attribution for the pinned optimized executable.

Physical record IDs are executable-specific, not stable source identifiers.
The explicit-forwarder and native-resolver copies must retain separate vectors,
even though their source symbol and control-flow hash match. Idle all-zero
ownership exercises only the true path and grants no accepted MC/DC pairs.
"""

import json

from compare_policy_lists import require
from quiescence_copies import CURRENT, ROOT, bindings, sha, sources
from runtime_source import validate_runtime_source


REPORT = CURRENT / 'quiescence-copies.json'
REPORT_SHA = '0b69e7ad451455d900efc3f639163a263795b8fd51bcfac0d8dbb39b8c64ff46'
IMAGE = 'ba0e85f29d8ba12c41f7cf4a4736f2909f2c69a013cc52f34f84cee78517abb7'
RECORDS = dict(explicit=14269, native=19241)


def expected_schedule():
    """Define required controls independently of the capture driver's schedule."""
    profiles = [(mode, reporting, signals)
                for mode in ('none', 'native', 'explicit')
                for reporting, signals in ((False, 1), (True, 0), (True, 1), (True, 2))]
    for order, cases, roles in (
            ('forward', profiles, ('ordinary', 'instrumented')),
            ('reverse', list(reversed(profiles)), ('instrumented', 'ordinary'))):
        for mode, reporting, signals in cases:
            for role in roles:
                yield order, mode, reporting, signals, role


def validate(report, *, require_current=True):
    """Keep the shared source method's two observed execution paths distinct.

    Historical replay can validate the capture against its pinned source commit
    while a newer checkout is under development. The command-line evidence gate
    keeps the default requirement that the pinned source is the current checkout.
    """
    require(report['schema'] == 1 and report['case'] == 'S01-RESOURCE-001/quiescence-copies' and
            report['scope'] == 'idle path attribution only; no accepted MC/DC pairs or complete predicate coverage',
            'quiescence scope or identity differs')
    validate_runtime_source(report['runtime_source'], ROOT, report['capture_commit'],
                            require_current=require_current)
    require(report['sources'] == sources(report['capture_commit'], current=require_current),
            'quiescence producer bindings differ')
    mapping, build, ordinary, symbol = bindings()
    require(report['build_source_commit'] == build['source_commit'] and report['symbol'] == symbol and
            report['binary_sha256'] == dict(instrumented=IMAGE, ordinary=ordinary['binary_sha256']) and
            build['binary_sha256'] == IMAGE and
            report['runtime_source'] == build['runtime_source'] and
            report['inventory_sha256'] == sha(CURRENT / 'inventory.json.gz') and
            report['mapping_sha256'] == sha(CURRENT / 'mapping-dispositions.json') and
            report['ordinary_record_sha256'] == sha(CURRENT / 'multi-interface-udp.json'),
            'quiescence executable, source or mapping differs')
    require([block['physical_record'] for block in mapping['functions'][symbol]['physical_counter_records']]
            == [RECORDS['explicit'], RECORDS['native']], 'quiescence compiled copies differ')
    require(len(report['rows']) == 48, 'quiescence schedule is incomplete')
    processes, paired = set(), {}
    for row, expected in zip(report['rows'], expected_schedule(), strict=True):
        require(tuple(row[k] for k in ('order', 'mode', 'reporting', 'signals', 'role')) == expected,
                'quiescence process schedule differs')
        process = row['process']
        identity = process['pid'], process['start_ticks'], process['namespace']
        require(all(type(process[k]) is int and process[k] > 0 for k in ('pid', 'start_ticks')) and
                identity not in processes and process['namespace'] != report['parent_namespace'],
                'quiescence process identity was reused or not isolated')
        processes.add(identity)
        require(row['exit_code'] == 0 and row['peer_probe'] is True and
                type(row['peer_queries']) is int and row['peer_queries'] == 0,
                'quiescence peer control or daemon outcome differs')
        observations = row['observations']
        require(observations['transport_snapshots'] == row['signals'] and
                type(observations['counter_lines']) is int and
                (observations['counter_lines'] > 0) == (row['signals'] > 0),
                'quiescence signal observation is missing')
        expected_phases = ['running'] * row['signals'] + ['shutdown'] if row['reporting'] else []
        require([frame['phase'] for frame in observations['frames']] == expected_phases,
                'quiescence resource frame coverage differs')
        for frame in observations['frames']:
            for mode in ('native', 'explicit'):
                value = frame[mode]
                if row['mode'] != mode:
                    require(value is None, 'unconfigured quiescence mode was reported as measured')
                else:
                    require(isinstance(value, dict) and value['version'] == (4 if mode == 'native' else 3) and
                            value['quiescent'] == 'true' and len(value['owners']) == 8 and
                            all(type(n) is int and n == 0 for n in value['owners'].values()),
                            'idle quiescence ownership or decision differs')
        key = row['order'], row['mode'], row['reporting'], row['signals']
        if key in paired:
            require(paired[key] == observations, 'instrumentation changed quiescence observations')
        else:
            paired[key] = observations
        if row['role'] == 'ordinary':
            require(row['copies'] is None, 'ordinary quiescence run claimed physical counters')
            continue
        require([block['physical_record'] for block in row['copies']] == [RECORDS['explicit'], RECORDS['native']],
                'physical quiescence counter copy was omitted or swapped')
        # Idle shutdown checks quiescence once, then formats its final report.
        # Each SIGUSR1 adds one formatting call on the configured resolver path.
        entries = row['signals'] + 2 if row['reporting'] and row['mode'] != 'none' else 0
        for block in row['copies']:
            active = row['mode'] in RECORDS and block['physical_record'] == RECORDS[row['mode']]
            count = entries if active else 0
            require(block['counters'] == [count] * 6 and block['branches'] == [[count, 0]] * 5,
                    'physical quiescence counters were merged, transferred or evaluated on the wrong path')
    return dict(processes=48, physical_profiles=24, reconciled_copies=RECORDS,
                accepted_pairs=0, complete_predicate_coverage=False, review='pending independent review')


def verify(*, require_current=True):
    """Verify the archive identity and, by default, require current source."""
    require(REPORT_SHA is not None and sha(REPORT) == REPORT_SHA, 'quiescence archive is not pinned or changed')
    return validate(json.loads(REPORT.read_bytes()), require_current=require_current)


if __name__ == '__main__':
    print(verify())
