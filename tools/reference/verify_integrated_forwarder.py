"""Current S05 forwarder qualification across stock, fixture-root and observer builds."""

import json

from check_signed_ecs_overlap import SOURCES, verify as verify_ecs
from compare_policy_lists import require
from compare_resolver_validation import same_record
from observe_cache import verify_pair
import replay_native_ecs_zero_denial as denial
from reviewed_evidence import verify_group
import verify_forwarder_trials as trials
import verify_forwarder_process_matrix as current_matrix
from runtime_qualification import qualify_runtime_source
from verify_s05_gap_evidence import validate_integrated_build
from verify_integrated_denial_supplement import verify as verify_denial_supplement

FOLDER = trials.FOLDER
CURRENT_DENIAL = trials.ROOT / 'evidence/s05/denial-current-fde05d41'
CURRENT_DENIAL_SHA = 'b8e1a76389394626d26177a32d7247f52676bc743dfe73e8e35156789c52d6b4'
ARCHIVED_CURRENT_DENIAL = trials.ROOT / 'evidence/s05/denial-current-22c13e01'
ARCHIVED_CURRENT_DENIAL_SHA = '7632437a9f928edb2e561ba3caed6de3fb75f08c10484101d44b118fcbb710eb'
ARCHIVED_DENIAL_SHA = '471df26de07d950c2068f74a2aaf270a9fccf633987a9a4dca59fe6de003f392'


def read(name):
    return json.loads((FOLDER/name).read_bytes())


def check_authority(record, build, expected):
    require(record['source_commit'] == build['peer_commit'] and
            set(record['source_sha256']) == set(expected['source_sha256']) and
            record['fixtures_sha256'] == expected['fixtures_sha256'],
            'integrated forwarder source or fixture set differs')
    validate_integrated_build(record, build['signed']['binary_sha256'], build['peer']['binary_sha256'],
                              require_current=False)
    require(same_record(record['results'], expected['results']),
            'integrated signed routes, client replies or peer work changed')


def check_processes(seen, pids):
    for pid in pids:
        require(type(pid) is int and pid > 0 and pid not in seen, 'integrated daemon identity reused')
        seen.add(pid)


def verify_archived_denial():
    """Keep both superseded denial captures independently archive-qualified."""
    folder = trials.FOLDER / 'current-denial-refresh'
    spec, original = denial.inputs_and_reference()
    denial.check_fixture(spec, original)
    verify_group(trials.ROOT, sorted(folder.glob('*.json')), ARCHIVED_DENIAL_SHA,
                 'archived integrated forwarder denial refresh')
    denial.verify_export(folder, spec, original, require_current=False)
    verify_group(trials.ROOT, sorted(ARCHIVED_CURRENT_DENIAL.glob('*.json')),
                 ARCHIVED_CURRENT_DENIAL_SHA, 'archived current-source denial pair')
    denial.verify_export(ARCHIVED_CURRENT_DENIAL, spec, original, require_current=False)


def check_matrix(build, seen):
    totals = [0, 0]
    for transport in ('dot', 'doh'):
        for schedule, expected in (('overlap', 16), ('exact', 24), ('zero-cap', 8)):
            record = read(f'ecs-{transport}-{schedule}.json')
            require((record['transport'], record['schedule'], record['source_commit']) ==
                    (transport, schedule, build['capture_commit']), 'signed matrix role or commit differs')
            verify_ecs(record, require_current=False)
            qualify_runtime_source(record.get('runtime_source'), trials.ROOT,
                                   record['source_commit'], require_current=False)
            require(record['overlay_sha256'] == build['matrix_observer_build']['pool_sha256'],
                    'signed ECS observer source differs from the measured build')
            for role in ('stock', 'observer'):
                require(record[role]['daemon_sha256'] == build['matrix'][role],
                        'signed matrix changed executable across profiles')
                for trial in record[role]['trials']:
                    check_processes(seen, [trial['daemon_pid']])
                    require(all(sum(q['source'] == source for q in trial['queries']) == expected
                                for source in SOURCES), 'signed ECS cold peer work differs')
                    totals[0] += len(trial['replies'])
                    totals[1] += len(trial['cache'])
    require(totals == [512, 256], 'signed ECS response or snapshot total differs')
    return totals


def check_denials(build, seen):
    spec, original = denial.inputs_and_reference()
    denial.check_fixture(spec, original)
    verify_group(trials.ROOT, sorted(CURRENT_DENIAL.glob('*.json')), CURRENT_DENIAL_SHA,
                 'integrated forwarder denial refresh')
    # Keep the original cache-publication ledger bound to its capture build.
    # A separate current-source replay below refreshes wire and peer-work
    # observations without relabeling historical internal cache snapshots.
    denial.verify_export(FOLDER, spec, original, require_current=False)
    stocks = [FOLDER/f'candidate-{part}.json' for part in 'ab']
    for path in stocks:
        report = json.loads(path.read_bytes())
        provenance = report['provenance']
        require(provenance['source_commit'] == build['denial_capture_commit'],
                'historical denial source differs from its capture build')
        qualify_runtime_source(provenance.get('runtime_source'), trials.ROOT,
                               build['denial_capture_commit'], require_current=False)
    verify_pair(FOLDER/'cache.json', spec, stocks)
    pair = read('comparison.json')
    require(pair['source_commit'] == build['denial_capture_commit'] and
            pair['daemon_executable_sha256'] == build['stock']['binary_sha256'],
            'scoped denial release binding differs')
    check_processes(seen, pair['process_ids'])
    for observer in read('cache.json'):
        require(observer['binary'] == build['observer']['binary_sha256'], 'scoped denial observer differs')
        check_processes(seen, [observer['pid']])
    refreshed_source = build['_source_requalification']['current_denial_source_commit']
    denial.verify_export(CURRENT_DENIAL, spec, original, require_current=False)
    current_pair = json.loads((CURRENT_DENIAL/'comparison.json').read_bytes())
    require(current_pair['source_commit'] == refreshed_source
            and current_pair['source_commit'] != build['denial_capture_commit'],
            'denial refresh source differs from its recorded revision')
    for part in 'ab':
        report = json.loads((CURRENT_DENIAL/f'candidate-{part}.json').read_bytes())
        provenance = report['provenance']
        require(provenance['source_commit'] == refreshed_source,
                'denial refresh report source differs from its pair')
        qualify_runtime_source(provenance.get('runtime_source'), trials.ROOT,
                               refreshed_source, require_current=False)
    check_processes(seen, current_pair['process_ids'])
    return len(current_pair['process_ids'])


def verify():
    build = trials.verify()
    verify_archived_denial()
    source_requalification = build['_source_requalification']
    seen = set()
    for part in 'ab':
        record = read(f'integrated-{part}.json')
        expected = json.loads((trials.S05/f'cache-state/integrated-{part}.json').read_bytes())
        check_authority(record, build, expected)
        check_processes(seen, record['process_ids'])
    replies, snapshots = check_matrix(build, seen)
    denial_refresh_daemons = check_denials(build, seen)
    require(len(seen) == 164, 'integrated daemon schedule incomplete')
    # The current denial pair is part of FOLDER and was checked above. This
    # supplemental pair is an independently retained historical repetition,
    # so it must remain bound to its own archived images.
    supplement = verify_denial_supplement(excluded_pids=seen)
    requalification = json.loads(trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())
    process_matrix = current_matrix.verify(
        requalification['process_matrix_capture'],
        expected_source=source_requalification['current_source_commit'],
        excluded_pids=seen,
    )
    return dict(source_requalification=source_requalification,
                authority_controls=94, signed_ecs_replies=replies, signed_ecs_snapshots=snapshots,
                denial_publications=16, forwarding_tests=len(build['forwarding_tests']['passed']),
                denial_refresh_daemons=denial_refresh_daemons,
                supplemental_denial_daemons=supplement['processes'],
                supplemental_denial_publications=supplement['cache_publications'],
                current_process_matrix_daemons=process_matrix['processes'],
                pending_rrsig_differences=process_matrix['pending_rrsig_differences'])


if __name__ == '__main__':
    result = verify()
    print(result, 'historical integrated forwarder and current-source scope checks passed. Independent review remains open.')
    if not result['source_requalification']['full_process_matrix_replayed']:
        raise SystemExit(3)
