"""Verify per-copy quiescence attribution for the pinned optimized executable.

Physical record IDs are executable-specific, not stable source identifiers.
Keep each physical vector separate. A shared record can only be attributed
to a resolver mode in a process running that mode alone. Idle all-zero
ownership exercises only the true path and grants no accepted MC/DC pairs.
"""

import argparse
import gzip
import json
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import tempfile

from compare_policy_lists import require
from quiescence_copies import CURRENT, ROOT, bindings, observations, profile, sha, sources
from runtime_source import same_runtime_source, validate_runtime_source


REPORT = CURRENT / 'quiescence-copies.json'
REPORT_SHAS = {
    'current-refresh-b882dd79': 'ccbfdd7f72d143dd07121ee4efaa600349bc7c2084cd531cf25ed6d7db386b39',
    'current-refresh-281598fe': '47dfe34f68f38da299c3f2dc6b9d5c7f14fb77de55c00f6f95223acef0a6bfa4',
    'current-refresh-4c99e593': 'bc457f7b03d82e81a1f2e9d3b6fbac0451ef89f06537caf70d16f0f17fd88b3b',
}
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


def native_resource_version(build, source=None):
    """Use a pinned historical schema or derive the current schema from its source."""
    binary = build['binary_sha256']
    if binary in NATIVE_RESOURCE_VERSIONS:
        return NATIVE_RESOURCE_VERSIONS[binary]
    if source is None:
        source = subprocess.check_output(
            ['git', 'show', build['source_commit'] + ':crates/tdns-resolver/src/pool.rs'],
            cwd=ROOT, text=False)
    versions = re.findall(rb'native_resource_budget version=(\d+)', source)
    require(len(versions) == 1, 'native quiescence resource schema is not uniquely bound to source')
    return int(versions[0])


def raw_profile_digest(row):
    """Return the uncompressed profile identity for either archive schema."""
    if 'run.profraw.gz' in row['raw_sha256']:
        return row['raw_profile_sha256']
    return row['raw_sha256']['run.profraw']

# Source-bound count of idle settle passes before the final shutdown report.
# Retained cohorts before 43505a77 sampled once; the current main.rs samples
# once before and once after joining listener services. Keep the executable
# counter expectation tied to these exact source snapshots.
QUIESCENCE_SETTLE_SAMPLES = {
    '156139a9f17c47d8613358b1538a1cdd7147656aa24f71ee1b0a6684b360279e': 1,
    '1c32d4a2e61971f4de20e81c662e76dfd34f3f2fb4c322d8c5a260473416bf73': 1,
    '24e0dfe72b1f985f99f12e08651db2ba36918292307813a55fd1b832125be36e': 1,
    '2ef21dd64a98aa17d7cdefe59f6ca7c0f121d6e66d8e17b5c273645df9b690cc': 1,
    '3810b428f764daddf65bee28db952ca1c09974b9278f4e9e25d08ee20518c8e2': 1,
    '44adf7a258649a506f845287401b104ea58e462a304b50474cde042360330b42': 1,
    '5506e93bbd73aaad3e3291b5852fc81ee6125c5ba723532a23baed7eb41d0c33': 1,
    '70d632abab43064626c38472574b6f00e7ee6d72c522270fd16e4ebefdb944b8': 1,
    '7d8cb337a0a3506bd2d8092d507e75df42ac46dbfe73a6e1680e1a4108ed6f77': 1,
    'd04af15b1afe1e596c1e95881dfb493b49cf62c3deedf7c6e169a7d2c4089522': 1,
    'd81d131e2909d350930a1cad8dd8172fce3fe8fd45c1122aee515e9ae5e90b6a': 1,
    'e6554d90b9d1e15e60e1803439d1d65e648100b5e213e9ae64d7affdf66e0026': 1,
    'e7db37bf3127961ca2399d0d59419404b733464bed246d3452b441e1e9ba6a7b': 1,
    'f0dd4b0bd5bad5350078cbb55907d911ccabec088bae08d6723fb51fc3c3b9e3': 1,
    'eb17060e23873335466df3b85df968e48e320afed27322c082cdfcc2cb1683c3': 2,
    # S01 added a cfg(test)-only admin-loopback assertion; the release source
    # retains the two settle passes measured for its runtime-equivalent base.
    '082c2bb912ca83ea04b4ea1170c73d09d2dd868cd51f004eccc95d7f638c9ada': 2,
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
    report_fields = {'schema', 'case', 'capture_commit', 'build_source_commit', 'runtime_source',
            'sources', 'binary_sha256', 'symbol', 'llvm_sha256', 'inventory_sha256', 'mapping_sha256',
            'ordinary_record_sha256', 'parent_namespace', 'scope', 'rows'}
    require(set(report) in (report_fields, report_fields | {'physical_records'}),
            'quiescence report fields differ')
    cohort = Path(cohort)
    validate_runtime_source(report['runtime_source'], ROOT, report['capture_commit'],
                            require_current=require_current)
    # Keep observer and source bindings pinned to their capture revision; the
    # runtime manifest above separately checks current release-source equality.
    require(report['sources'] == sources(report['capture_commit'], current=False),
            'quiescence producer bindings differ')
    main_source_sha = report['sources'].get('crates/tdnsd/src/main.rs')
    require(main_source_sha in QUIESCENCE_SETTLE_SAMPLES,
            'quiescence shutdown-call source accounting is not registered')
    settle_samples = QUIESCENCE_SETTLE_SAMPLES[main_source_sha]
    mapping, build, ordinary, symbol = bindings(cohort)
    require(report['build_source_commit'] == build['source_commit'] and report['symbol'] == symbol and
            report['binary_sha256'] == dict(instrumented=build['binary_sha256'], ordinary=ordinary['binary_sha256']) and
            report['llvm_sha256'] == build['llvm_sha256']['llvm-profdata'] and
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
    require(type(report['rows']) is list, 'quiescence process rows are not a list')
    require(len(report['rows']) == 48, 'quiescence schedule is incomplete')
    processes, paired = set(), {}
    for row, expected in zip(report['rows'], expected_schedule(), strict=True):
        require(type(row) is dict and type(row.get('raw_sha256')) is dict,
                'quiescence process row is malformed')
        row_fields = {'order', 'mode', 'reporting', 'signals', 'role', 'process', 'peer_probe',
                      'peer_queries', 'exit_code', 'observations', 'raw_sha256', 'copies'}
        if row.get('role') == 'instrumented' and 'run.profraw.gz' in row['raw_sha256']:
            row_fields |= {'raw_profile_sha256', 'raw_profile_archive_sha256'}
        require(set(row) == row_fields,
                'quiescence row fields differ')
        require(type(row['reporting']) is bool and type(row['signals']) is int and
                type(row['peer_probe']) is bool and type(row['peer_queries']) is int and
                type(row['exit_code']) is int,
                'quiescence process observation types differ')
        require(tuple(row[k] for k in ('order', 'mode', 'reporting', 'signals', 'role')) == expected,
                'quiescence process schedule differs')
        process = row['process']
        require(type(process) is dict and set(process) == {'pid', 'start_ticks', 'namespace'} and
                type(process['namespace']) is str,
                'quiescence process identity fields differ')
        identity = process['pid'], process['start_ticks'], process['namespace']
        require(all(type(process[k]) is int and process[k] > 0 for k in ('pid', 'start_ticks')) and
                identity not in processes and process['namespace'] != report['parent_namespace'],
                'quiescence process identity was reused or not isolated')
        processes.add(identity)
        require(row['exit_code'] == 0 and row['peer_probe'] is True and
                type(row['peer_queries']) is int and row['peer_queries'] == 0,
                'quiescence peer control or daemon outcome differs')
        observations = row['observations']
        require(type(observations) is dict and
                set(observations) == {'frames', 'transport_snapshots', 'counter_lines'} and
                type(observations['frames']) is list and
                type(observations['transport_snapshots']) is int,
                'quiescence resource observations differ')
        require(observations['transport_snapshots'] == row['signals'] and
                type(observations['counter_lines']) is int and
                (observations['counter_lines'] > 0) == (row['signals'] > 0),
                'quiescence signal observation is missing')
        expected_phases = ['running'] * row['signals'] + ['shutdown'] if row['reporting'] else []
        require(all(type(frame) is dict and set(frame) == {'phase', 'native', 'explicit'}
                    for frame in observations['frames']) and
                [frame['phase'] for frame in observations['frames']] == expected_phases,
                'quiescence resource frame coverage differs')
        for frame in observations['frames']:
            for mode in ('native', 'explicit'):
                value = frame[mode]
                if row['mode'] != mode:
                    require(value is None, 'unconfigured quiescence mode was reported as measured')
                else:
                    version = native_resource_version(build) if mode == 'native' else 3
                    require(type(value) is dict and set(value) == {'version', 'quiescent', 'owners'},
                            'idle quiescence snapshot fields differ')
                    require(type(value['version']) is int and value['version'] == version,
                            'idle quiescence schema version differs from its source')
                    require(value['quiescent'] == 'true',
                            f'{mode} idle resource monitor did not report quiescence')
                    require(type(value['owners']) is dict and set(value['owners']) == {
                                'managed_connections_reserved', 'managed_connections_claimed',
                                'managed_connection_waiters', 'managed_quic_retiring_reservations',
                                'managed_upstream_connections_reserved', 'managed_upstream_connections_claimed',
                                'managed_upstream_waiters', 'managed_upstream_quic_retiring_reservations'},
                            'idle quiescence owner fields differ')
                    require(all(type(n) is int for n in value['owners'].values()),
                            'idle quiescence owner counters are not measured integers')
                    require(all(n == 0 for n in value['owners'].values()),
                            f'{mode} idle quiescence ownership is nonzero: {value["owners"]}')
        key = row['order'], row['mode'], row['reporting'], row['signals']
        if key in paired:
            require(paired[key] == observations, 'instrumentation changed quiescence observations')
        else:
            paired[key] = observations
        if row['role'] == 'ordinary':
            expected_files = {'stdout', 'stderr'} | ({'resolver.json'} if row['mode'] == 'native' else set())
            require(isinstance(row.get('raw_sha256'), dict) and set(row['raw_sha256']) == expected_files and
                    all(re.fullmatch(r'[a-f0-9]{64}', value) for value in row['raw_sha256'].values()),
                    'ordinary quiescence file digests differ')
            require(row['copies'] is None, 'ordinary quiescence run claimed physical counters')
            continue
        require(isinstance(row.get('raw_sha256'), dict), 'instrumented quiescence file digests are missing')
        profile_names = {name for name in row['raw_sha256'] if name in ('run.profraw', 'run.profraw.gz')}
        require(len(profile_names) == 1, 'instrumented quiescence raw profile identity is missing')
        expected_files = {'stdout', 'stderr', 'llvm.txt', *profile_names}
        if row['mode'] == 'native':
            expected_files.add('resolver.json')
        require(set(row['raw_sha256']) == expected_files and
                all(re.fullmatch(r'[a-f0-9]{64}', value) for value in row['raw_sha256'].values()),
                'instrumented quiescence file digests differ')
        if 'run.profraw.gz' in profile_names:
            require(re.fullmatch(r'[a-f0-9]{64}', row.get('raw_profile_sha256', '')) and
                    row['raw_sha256']['run.profraw.gz'] == row.get('raw_profile_archive_sha256'),
                    'compressed quiescence profile identity differs')
        require(type(row['copies']) is list and
                all(type(block) is dict and set(block) == {'physical_record', 'counters', 'branches'}
                    and type(block['physical_record']) is int for block in row['copies']) and
                [block['physical_record'] for block in row['copies']] == physical_order,
                'physical quiescence counter copy was omitted or swapped')
        # SIGUSR1 reports, source-bound idle settle passes and the final report
        # each evaluate the configured resolver path once.
        entries = row['signals'] + settle_samples + 1 \
            if row['reporting'] and row['mode'] != 'none' else 0
        for block in row['copies']:
            active = row['mode'] in pinned_records and block['physical_record'] == pinned_records[row['mode']]
            count = entries if active else 0
            require(type(block['counters']) is list and len(block['counters']) == 6 and
                    all(type(value) is int for value in block['counters']) and
                    type(block['branches']) is list and len(block['branches']) == 5 and
                    all(type(branch) is list and len(branch) == 2 and
                        all(type(value) is int for value in branch) for branch in block['branches']) and
                    block['counters'] == [count] * 6 and block['branches'] == [[count, 0]] * 5,
                    'physical quiescence counters were merged, transferred or evaluated on the wrong path')
    require(report.get('physical_records') in (None, pinned_records),
            'reported physical-record attribution differs from observed path vectors')
    return dict(processes=48, physical_profiles=24, reconciled_copies=pinned_records,
                accepted_pairs=0, complete_predicate_coverage=False, review='pending independent review')


def verify(*, require_current=True):
    """Verify the archive identity and, by default, require current source."""
    expected = REPORT_SHAS.get(REPORT.parent.name)
    require(expected is not None and sha(REPORT) == expected, 'quiescence archive is not pinned or changed')
    return validate(json.loads(REPORT.read_bytes()), require_current=require_current)


def audit(report, cohort, work, binary):
    """Reconstruct retained process logs and each compressed profile from the capture directory."""
    mapping, build, _, symbol = bindings(cohort)
    sysroot = Path(subprocess.check_output(
        ['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())
    llvm = sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata'
    require(sha(llvm) == report['llvm_sha256'] == build['llvm_sha256']['llvm-profdata'],
            'quiescence raw audit LLVM identity differs')
    work = Path(work)
    require((work / 'report.json').is_file() and
            json.loads((work / 'report.json').read_bytes()) == report,
            'quiescence raw audit report differs from the submitted report')
    require({path.name for path in work.iterdir() if path.is_dir()} == {str(index) for index in range(48)},
            'quiescence raw audit process folder set differs')
    for index, row in enumerate(report['rows']):
        folder = work / str(index)
        require(folder.is_dir(), 'quiescence raw audit process folder is missing')
        for name, digest in row['raw_sha256'].items():
            path = folder / name
            require(path.is_file() and sha(path) == digest,
                    'quiescence retained process file digest differs')
        require(observations((folder / 'stderr').read_text()) == row['observations'],
                'quiescence retained stderr observations differ')
        if row['role'] != 'instrumented':
            require(not (folder / 'run.profraw').exists() and not (folder / 'run.profraw.gz').exists(),
                    'ordinary quiescence process emitted a profile')
            continue
        raw_archive = folder / 'run.profraw'
        compressed_archive = folder / 'run.profraw.gz'
        require(raw_archive.is_file() != compressed_archive.is_file(),
                'instrumented quiescence profile archive is missing or ambiguous')
        raw = gzip.decompress(compressed_archive.read_bytes()) if compressed_archive.is_file() else raw_archive.read_bytes()
        require(sha256(raw).hexdigest() == raw_profile_digest(row),
                'quiescence reconstructed raw profile digest differs')
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            raw_path = temporary / 'run.profraw'
            llvm_output = temporary / 'llvm.txt'
            raw_path.write_bytes(raw)
            copies = profile(raw_path, mapping, symbol, llvm, llvm_output, binary)
            require(copies == row['copies'] and llvm_output.read_bytes() == (folder / 'llvm.txt').read_bytes(),
                    'quiescence raw LLVM physical counters differ')
    return dict(processes=len(report['rows']), instrumented_profiles=sum(
        row['role'] == 'instrumented' for row in report['rows']), raw_profiles_reconstructed=True)


def verify_report(report_path, cohort, *, work=None, binary=None, require_current=True):
    """Verify a separately refreshed cohort without weakening the pinned archive check."""
    report = json.loads(Path(report_path).read_bytes())
    result = validate(report, cohort=cohort, require_current=require_current)
    if work is not None:
        require(binary is not None, 'raw quiescence audit requires the instrumented executable')
        return result, audit(report, cohort, work, binary)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--cohort', type=Path, default=CURRENT)
    parser.add_argument('--work', type=Path, help='retained raw capture directory for independent reconstruction')
    parser.add_argument('--binary', type=Path, help='instrumented daemon for raw profile binding')
    args = parser.parse_args()
    if args.report:
        print(verify_report(args.report, args.cohort, work=args.work, binary=args.binary))
    else:
        result = verify()
        if args.work:
            require(args.binary is not None, 'raw quiescence audit requires the instrumented executable')
            print(result, audit(json.loads(REPORT.read_bytes()), args.cohort,
                                args.work, args.binary.resolve()))
        else:
            print(result)
