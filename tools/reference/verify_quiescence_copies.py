"""Verify per-copy quiescence attribution for the pinned optimized executable.

Physical record IDs are executable-specific, not stable source identifiers.
Keep each physical vector separate. A shared record can only be attributed
to a resolver mode in a process running that mode alone. Idle all-zero
ownership exercises only the true path and grants no accepted MC/DC pairs.
"""

import json
from pathlib import Path
import argparse
import re

from compare_policy_lists import require
from quiescence_copies import CURRENT, ROOT, bindings, sha, sources
from runtime_source import same_runtime_source, validate_runtime_source


REPORT = CURRENT / 'quiescence-copies.json'
REPORT_SHA = '296b6880c10fce3e1f01df82644de8029b398e48affe1d05faa2831815a4e48f'
IMAGE = 'ba0e85f29d8ba12c41f7cf4a4736f2909f2c69a013cc52f34f84cee78517abb7'
RECORDS = dict(explicit=14269, native=19241)
SHARED_IMAGE = '4e1300a7763cd3c56c54f9e07573f3652d7d2f3e6cd7fe11d3f1848a755cd18b'
SHARED_RECORDS = {
    '88ee76e017e3d32bcd627222def87afc2536f88531d2a49c216e9ab4cb388fd6': 16829,
    '307b98c2855cb493e269b6a67334d14b703f88d38794dbf2bc19e6de10f6716b': 18808,
    '4f59bcf2ecdbb539e688ad0b54cf33cd4590a0020c3069372ff5b2543ebc35a5': 21841,
    '8dfff0f0972b48ca1f8f0b6e87abcdd8f0751c22f9cd05231f82328702079d1b': 18808,
    '9761f3b2bba50e1574e967ffd3d64f0ae35635e2d66b84d149201fe943a49bb9': 18808,
    'ae9c8f213582bc3ad9dcc99f4c10e3fd0430eeb5015d23d6065eef368e482147': 18497,
    'b4661923c1abd4bc95f8f123510393096509c03c6a7fd73467e71952fff5e6ff': 18497,
    'ae904043342ddc3d00c36e7554c9d7ae01ab2ab3253613be6e6a92ec65481431': 17665,
    'dbcfacb4ba7878a056ba0ef8448e9a0b34dfa30fc1000e30d0d838a3c87af47c': 17673,
    '75a035d156e171fba6900646c35ace988a6ecf57b67ecbd80359e2cd1bf538e0': 14900,
    'bca7327ef23cc559139300790ac5afdd554676ec794ed524a12ebe276db68968': 14947,
    SHARED_IMAGE: 17975,
    '708e4528f7d450af890b1feebe7b56a8dcda741d894a3aa6d33e2adbe4741636': 14854,
}
NATIVE_RESOURCE_VERSIONS = {
    'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14': 6,
    '50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5': 6,
    '88ee76e017e3d32bcd627222def87afc2536f88531d2a49c216e9ab4cb388fd6': 6,
    '5f259ecb3f5ede5bb2aae4938e665497de2095fa350f3d9b7d21264924d7267b': 6,
    'c2d2da797076c854e1cb32e70df62d8b8d5a3561ebca2128d9ef01e246f4b76d': 6,
    '4da0716d0e5eee702850f793fd5c62a2978f7ad8441c65d5f644d674a57b9b71': 6,
    '307b98c2855cb493e269b6a67334d14b703f88d38794dbf2bc19e6de10f6716b': 6,
    '4f59bcf2ecdbb539e688ad0b54cf33cd4590a0020c3069372ff5b2543ebc35a5': 6,
    '8dfff0f0972b48ca1f8f0b6e87abcdd8f0751c22f9cd05231f82328702079d1b': 6,
    '9761f3b2bba50e1574e967ffd3d64f0ae35635e2d66b84d149201fe943a49bb9': 6,
    'ae9c8f213582bc3ad9dcc99f4c10e3fd0430eeb5015d23d6065eef368e482147': 6,
    'b4661923c1abd4bc95f8f123510393096509c03c6a7fd73467e71952fff5e6ff': 6,
    'ae904043342ddc3d00c36e7554c9d7ae01ab2ab3253613be6e6a92ec65481431': 6,
    'dbcfacb4ba7878a056ba0ef8448e9a0b34dfa30fc1000e30d0d838a3c87af47c': 6,
}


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


def validate(report, *, cohort=CURRENT, require_current=True):
    """Keep the shared source method's two observed execution paths distinct.

    Historical replay can validate the capture against its pinned source commit
    while a newer checkout is under development. The command-line evidence gate
    keeps the default requirement that the pinned source is the current checkout.
    """
    require(report['schema'] == 1 and report['case'] == 'S01-RESOURCE-001/quiescence-copies' and
            report['scope'] == 'idle path attribution only; no accepted MC/DC pairs or complete predicate coverage',
            'quiescence scope or identity differs')
    cohort = Path(cohort)
    validate_runtime_source(report['runtime_source'], ROOT, report['capture_commit'],
                            require_current=require_current)
    require(report['sources'] == sources(report['capture_commit'], current=require_current),
            'quiescence producer bindings differ')
    mapping, build, ordinary, symbol = bindings(cohort)
    require(report['build_source_commit'] == build['source_commit'] and report['symbol'] == symbol and
            report['binary_sha256'] == dict(instrumented=build['binary_sha256'], ordinary=ordinary['binary_sha256']) and
            same_runtime_source(ROOT, report['capture_commit'], build['source_commit']) and
            report['inventory_sha256'] == sha(cohort / 'inventory.json.gz') and
            report['mapping_sha256'] == sha(cohort / 'mapping-dispositions.json') and
            report['ordinary_record_sha256'] == sha(cohort / 'multi-interface-udp.json'),
            'quiescence executable, source or mapping differs')
    physical_order = [block['physical_record'] for block in mapping['functions'][symbol]['physical_counter_records']]
    if build['binary_sha256'] in SHARED_RECORDS:
        require(physical_order == [SHARED_RECORDS[build['binary_sha256']]], 'shared quiescence record differs')
    else:
        require(len(physical_order) == 2 and len(set(physical_order)) == 2,
                'quiescence compiled copies are not two distinct records')
    observed_records = {}
    for mode in ('explicit', 'native'):
        active = {block['physical_record'] for row in report['rows']
                  if row['role'] == 'instrumented' and row['mode'] == mode and
                  row['reporting'] and row['signals'] == 1
                  for block in row['copies'] if any(block['counters'])}
        require(len(active) == 1, f'{mode} reporting path did not isolate one physical counter block')
        observed_records[mode], = active
    pinned_records = report.get('physical_records')
    if pinned_records is None and report['binary_sha256']['instrumented'] == IMAGE:
        require(physical_order == [RECORDS['explicit'], RECORDS['native']] and observed_records == RECORDS,
                'historical quiescence compiled copies differ')
        pinned_records = RECORDS
    elif pinned_records is None:
        pinned_records = observed_records
    require(type(pinned_records) is dict and set(pinned_records) == {'explicit', 'native'} and
            all(type(value) is int for value in pinned_records.values()) and
            set(pinned_records.values()) == set(physical_order) and
            pinned_records == observed_records,
            'quiescence physical-record attribution is missing or ambiguous')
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
                    version = NATIVE_RESOURCE_VERSIONS.get(build['binary_sha256'], 4) if mode == 'native' else 3
                    require(isinstance(value, dict) and value['version'] == version and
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
        profile_names = {name for name in row['raw_sha256'] if name in ('run.profraw', 'run.profraw.gz')}
        require(len(profile_names) == 1, 'instrumented quiescence raw profile identity is missing')
        if 'run.profraw.gz' in profile_names:
            require(re.fullmatch(r'[a-f0-9]{64}', row.get('raw_profile_sha256', '')) and
                    row['raw_sha256']['run.profraw.gz'] == row.get('raw_profile_archive_sha256'),
                    'compressed quiescence profile identity differs')
        require([block['physical_record'] for block in row['copies']] == physical_order,
                'physical quiescence counter copy was omitted or swapped')
        # Idle shutdown checks quiescence once, then formats its final report.
        # Each SIGUSR1 adds one formatting call on the configured resolver path.
        entries = row['signals'] + 2 if row['reporting'] and row['mode'] != 'none' else 0
        for block in row['copies']:
            active = row['mode'] in pinned_records and block['physical_record'] == pinned_records[row['mode']]
            count = entries if active else 0
            require(block['counters'] == [count] * 6 and block['branches'] == [[count, 0]] * 5,
                    'physical quiescence counters were merged, transferred or evaluated on the wrong path')
    require(report.get('physical_records') in (None, pinned_records),
            'reported physical-record attribution differs from observed path vectors')
    return dict(processes=48, physical_profiles=24, reconciled_copies=pinned_records,
                accepted_pairs=0, complete_predicate_coverage=False, review='pending independent review')


def verify(*, require_current=True):
    """Verify the archive identity and, by default, require current source."""
    require(REPORT_SHA is not None and sha(REPORT) == REPORT_SHA, 'quiescence archive is not pinned or changed')
    return validate(json.loads(REPORT.read_bytes()), require_current=require_current)


def verify_report(report_path, cohort, *, require_current=True):
    """Verify a separately refreshed cohort without weakening the pinned archive check."""
    return validate(json.loads(Path(report_path).read_bytes()), cohort=cohort,
                    require_current=require_current)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--cohort', type=Path, default=CURRENT)
    args = parser.parse_args()
    if args.report:
        print(verify_report(args.report, args.cohort))
    else:
        print(verify())
