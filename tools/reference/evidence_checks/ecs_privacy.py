"""S05 ECS inference, private sources and zero-cap replay histories."""

import hashlib
import json
import subprocess
from compare import ROOT
from verify_native_route_pairs import verify as verify_native_route_pairs
from observe_private_cache import check as verify_private_cache
from observe_zero_cap_cache import (
    check as verify_zero_cap_cache,
    controls as zero_cap_cache_controls,
)
from reviewed_evidence import verify_group
from compare_resolver_iterative_ecs import validate_reference as validate_iterative_ecs_reference
from compare_resolver_ecs_reporting import validate_report as validate_resolver_ecs_reporting_report
from compare_resolver_ecs_private import validate_report as validate_resolver_ecs_private_report
from compare_resolver_ecs_benchmark_source import validate_reference as validate_ecs_benchmark_source_reference
from compare_resolver_ecs_benchmark_distinct import validate_reference as validate_ecs_benchmark_distinct_reference
from compare_resolver_ecs_explicit_zero_net import validate_reference as validate_ecs_explicit_zero_net_reference
from compare_resolver_ecs_cap_zero_no_client import validate_reference as validate_ecs_cap_zero_no_client_reference
from compare_resolver_ecs_cap_zero_explicit import validate_reference as validate_ecs_cap_zero_explicit_reference
from replay_native_ecs_private import (
    compare_independent as compare_native_ecs_private,
    validate_report as validate_native_ecs_private_report,
)
from replay_native_ecs_zero_boundaries import (
    compare_independent as compare_native_ecs_zero_boundaries,
    validate_report as validate_native_ecs_zero_boundaries_report,
)
from replay_native_ecs_cap_zero import compare_independent as compare_native_ecs_cap_zero
from replay_native_ecs_benchmark_source import (
    compare_independent as compare_native_ecs_benchmark_source,
    validate_report as validate_native_ecs_benchmark_source_report,
)
from replay_native_ecs_benchmark_distinct import compare_independent as compare_native_ecs_benchmark_distinct
from .sources import verify_historical_source


def verify():
    s05 = ROOT / 'evidence/s05'
    iterative_ecs_input_path = s05 / 'resolver-iterative-unsolicited-ecs-inputs.json'
    iterative_ecs_report_path = s05 / 'resolver-iterative-unsolicited-ecs-reference.json'
    iterative_ecs_input_bytes = iterative_ecs_input_path.read_bytes()
    validate_iterative_ecs_reference(
        json.loads(iterative_ecs_report_path.read_bytes()),
        json.loads(iterative_ecs_input_bytes), iterative_ecs_input_bytes, ROOT,
        json.loads((s05 / 'resolver-validation-reference.json').read_bytes())['provenance'],
        require_current=False)
    verify_group(ROOT, [iterative_ecs_input_path, iterative_ecs_report_path],
                 'd79e8ee5f1f0a1e612d439249213c6a6c653b3512c309d4ff4df943da07be556',
                 'S05 original iterative unsolicited ECS reference')
    print('S05 original iterative resolver served an unsolicited ECS leaf warm across clients with zero second peer requests, both validation modes.')
    ecs_reporting_report_path = s05 / 'resolver-ecs-reporting-reference.json'
    validate_resolver_ecs_reporting_report(
        json.loads(ecs_reporting_report_path.read_bytes()), iterative_ecs_input_path, ROOT,
        require_current=False)
    verify_group(ROOT, [iterative_ecs_input_path, ecs_reporting_report_path],
                 'c6e06f42cb7ebc6e13455751d45ad15b4472d555391418b14f2532a9a4829cb5',
                 'S05 original unsolicited ECS reporting reference')
    print('S05 original unsolicited ECS reporting shows a cache hit on the second client with no ECS field in the file log or direct cache A record.')
    ecs_private_input_path = s05 / 'resolver-ecs-private-source-inputs.json'
    ecs_private_report_path = s05 / 'resolver-ecs-private-source-reference.json'
    validate_resolver_ecs_private_report(
        json.loads(ecs_private_report_path.read_bytes()), ecs_private_input_path, ROOT)
    verify_group(ROOT, [ecs_private_input_path, ecs_private_report_path],
                 'c28fdf43c527517f04fa7e08a1cabb91d09cd2fe9e1e87460dd2c310286b9830',
                 'S05 original ECS private-source reference')
    print('S05 original private socket and private client ECS cases sent no ECS upstream; explicit private ECS was omitted from the warm client reply.')
    ecs_explicit_zero_net_paths = [
        s05 / 'resolver-ecs-explicit-zero-net-inputs.json',
        s05 / 'resolver-ecs-explicit-zero-net-reference.json',
    ]
    validate_ecs_explicit_zero_net_reference(
        json.loads(ecs_explicit_zero_net_paths[1].read_bytes()), require_current=False)
    verify_group(ROOT, ecs_explicit_zero_net_paths,
                 'dd27dad0cb23cee38dadf7cdbc19c18f873dc83de04ac328451efcd87e94133a',
                 'S05 original explicit 0NET ECS reference')
    print('S05 original explicit 0NET client ECS was sent upstream and retained with source/scope 8 across cold and warm replies.')
    ecs_cap_zero_no_client_paths = [
        s05 / 'resolver-ecs-cap-zero-no-client-inputs.json',
        s05 / 'resolver-ecs-cap-zero-no-client-reference.json',
    ]
    validate_ecs_cap_zero_no_client_reference(
        json.loads(ecs_cap_zero_no_client_paths[1].read_bytes()))
    verify_group(ROOT, ecs_cap_zero_no_client_paths,
                 '796c2fc72799b10c6470084eb8eb45e2b5d646eab676ce95b8ea0255d725974b',
                 'S05 original zero-cap no-client ECS reference')
    print('S05 original zero maximum accepted a no-client-ECS loopback route; upstream and client ECS were absent, with one cold and zero warm peer requests.')
    ecs_cap_zero_explicit_paths = [
        s05 / 'resolver-ecs-cap-zero-explicit-inputs.json',
        s05 / 'resolver-ecs-cap-zero-explicit-reference.json',
    ]
    validate_ecs_cap_zero_explicit_reference(json.loads(ecs_cap_zero_explicit_paths[1].read_bytes()))
    verify_group(ROOT, ecs_cap_zero_explicit_paths,
                 'e4b73fa0ab5f9c1b52b5a2c61cd9d7dc9e62fdd8fb1f85dde4a762ccc24571bc',
                 'S05 original explicit-client ECS under zero maximum reference')
    print('S05 original maximum zero sent ECS source zero upstream for an explicit /24 client; cold source zero became warm source /24, with scope zero and no new warm peer work.')
    pre_ede_native_ecs_zero_boundary_paths = [
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-a.json',
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-b.json',
    ]
    pre_ede_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                        for path in pre_ede_native_ecs_zero_boundary_paths]
    for report in pre_ede_native_ecs_zero_boundary:
        validate_native_ecs_zero_boundaries_report(report, require_current=False)
    if set(pre_ede_native_ecs_zero_boundary[0]['process_ids']) & set(
            pre_ede_native_ecs_zero_boundary[1]['process_ids']):
        raise ValueError('S05 pre-EDE native zero-boundary process identity reused')
    verify_group(ROOT, pre_ede_native_ecs_zero_boundary_paths,
                 'bb43b1b0625d7267b24a77d7f941fddf60b8eab7f3662a02b4a0f19cb8016d83',
                 'S05 pre-EDE native zero-boundary daemon replay')
    pre_final_native_ecs_zero_boundary_paths = [
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-e3db628-a.json',
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-e3db628-b.json',
    ]
    pre_final_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                          for path in pre_final_native_ecs_zero_boundary_paths]
    for report in pre_final_native_ecs_zero_boundary:
        validate_native_ecs_zero_boundaries_report(report, require_current=False)
    if (set(pre_final_native_ecs_zero_boundary[0]['process_ids'])
            & set(pre_final_native_ecs_zero_boundary[1]['process_ids'])):
        raise ValueError('S05 pre-positive-EDE native zero-boundary process identity reused')
    verify_group(ROOT, pre_final_native_ecs_zero_boundary_paths,
                 'e0cd99244f9b94dfab1a1bb9233c9b250065738f8fdaecd91a2ff1cef8a6656c',
                 'S05 pre-positive-EDE native zero-boundary daemon replay')
    pre_scope_native_ecs_zero_boundary_paths = [
        s05 / 'resolver-ecs-zero-boundaries-native-pre-scope-a.json',
        s05 / 'resolver-ecs-zero-boundaries-native-pre-scope-b.json',
    ]
    pre_scope_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                          for path in pre_scope_native_ecs_zero_boundary_paths]
    for report in pre_scope_native_ecs_zero_boundary:
        validate_native_ecs_zero_boundaries_report(report, require_current=False)
    if (set(pre_scope_native_ecs_zero_boundary[0]['process_ids'])
            & set(pre_scope_native_ecs_zero_boundary[1]['process_ids'])):
        raise ValueError('S05 pre-scope native zero-boundary process identity reused')
    verify_group(ROOT, pre_scope_native_ecs_zero_boundary_paths,
                 'cd3afb5e573e82ef32f2effe3c81777d986976b815f7c5ec69bb8bc0e2c967a9',
                 'S05 pre-scope native zero-boundary daemon replay')
    native_ecs_zero_boundary_paths = [
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-a.json',
        s05 / 'resolver-ecs-zero-boundaries-native-candidate-b.json',
    ]
    compare_native_ecs_zero_boundaries(*native_ecs_zero_boundary_paths,
                                       require_current=False, expected_do=True)
    verify_group(ROOT, native_ecs_zero_boundary_paths,
    'f4787869388c456e67f4b117a96944e119d6a04656f14a25974e2dafc5652de4',
                 'S05 historical native ECS zero-boundary daemon replay')
    for path in native_ecs_zero_boundary_paths:
        verify_historical_source(json.loads(path.read_bytes())['provenance'],
                                 'S05 historical native ECS zero-boundary daemon replay')
    print('S05 historical native ECS zero-boundary replay withheld explicit 0NET ECS and rejected an ECS-enabled zero cap; current-source matrix remains open.')
    for revision, digest, current in (
            ('candidate', '073c2f206e207c7ee7b5e56b5999fa360ce2a8cc73a57d3bf2e1350ae62bbec5', False),
            ('54ae4b1', '170254c35c444c8fc4e8b7787996e14be50aa096c6a2ed09618f3b0bed76a1b1', False),
            ('a3d859a', 'b53091d3e9a85582af8d800e159e1f2eddfe71bfe6ca1636bf6376c35745eb48', False),
            ('f81a7e3', '2088f505e3e53632722609ce178d526db32e21797359d96b5a8d5e1761e401b2', False),
            ('68700e9', '0da253a6d24b7d7c5e35b5571f648d4c52269087c573ca8a1cb79f7a86716e24', False),
            ('06127c1', 'e97b4ca974b59f83b8f106eacae63796bd8b9427a2c595b4ba30f411bf185d80', False),
            ('608c18b', 'f88a53eefb8a7a85585e47d371b5856f5908acdc9234150233efc6d20de8fd38', False),
            ('d91aae8', 'fc8e1380c494cd4b740467b07e18698975763843fb23f22fb7f19d7b3f78b12c', False),
            ('a7330b6', '68871d6a35c70b6a9ce7df2a261c3fbba0abab5a84afd9432344503bff0c2101', False),
            ('68dc24e', 'd4e15d842873bdd292244c71eb0aed9975b796215ef8377b57fc3a2b558252aa', False),
            ('a15ba75', 'ae2327a21e3bd12c931d8ce2e707694d2a8b1fd278acec967c1fa6db90b2806d', False)):
        native_ecs_cap_zero_paths = [s05 / f'resolver-ecs-cap-zero-native-{revision}-{part}.json'
                                   for part in ('a', 'b')]
        native_ecs_cap_zero_pair_path = s05 / f'resolver-ecs-cap-zero-native-{revision}-pair.json'
        native_ecs_cap_zero_pair = compare_native_ecs_cap_zero(
            *native_ecs_cap_zero_paths, require_current=current, expected_do=True)
        if native_ecs_cap_zero_pair != json.loads(native_ecs_cap_zero_pair_path.read_bytes()):
            raise ValueError('S05 native ECS zero-cap pair changed')
        verify_group(ROOT, [*native_ecs_cap_zero_paths, native_ecs_cap_zero_pair_path], digest,
                     f'S05 native ECS zero-cap daemon replay at {revision}')
    native_route_current = verify_native_route_pairs()
    print('S05 native route source current:', native_route_current)
    route_status = 'current-source' if native_route_current else 'historical; current-source requalification required'
    print(f'S05 {route_status} native ECS zero-cap replay accepted both routes, sent explicit source /0 upstream, echoed client /24 with scope /0 and reused warm answers with no second peer work.')
    zero_cap_cache_path = s05 / 'resolver-ecs-cap-zero-cache-7d7a80e.json'
    verify_group(ROOT, [zero_cap_cache_path],
                 'd9f96bbeb5a1237e6f37270408b26ad59b2dc9bf5f1a0375a1a854c6b6accd4c',
                 'S05 native ECS zero-cap cache publication and selection')
    zero_cap_cache = json.loads(zero_cap_cache_path.read_bytes())
    verify_zero_cap_cache(zero_cap_cache)
    zero_cap_cache_controls(zero_cap_cache)
    print('S05 zero-cap cache observer matched stock replies and peer work. '
          'It verified unscoped and covering /0 entries on publication and warm reuse.')
    native_ecs_private_path = s05 / 'resolver-ecs-private-daemon-candidate.json'
    historical_native_ecs_private = json.loads(native_ecs_private_path.read_bytes())
    validate_native_ecs_private_report(historical_native_ecs_private, require_current=False)
    verify_group(ROOT, [native_ecs_private_path],
                 '410cb66afcd5566ab3ad28d6000dee2539e2ba7077289ece1357caecb3d5da65',
                 'S05 historical native ECS private-source Rust daemon replay')
    historical_native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-candidate-3849830-a.json',
        s05 / 'resolver-ecs-private-daemon-candidate-3849830-b.json',
    ]
    historical_native_ecs_private_pair = [json.loads(path.read_bytes())
                                          for path in historical_native_ecs_private_paths]
    for report in historical_native_ecs_private_pair:
        validate_native_ecs_private_report(report, require_current=False)
        if (report['results'] != historical_native_ecs_private['results']
                or report['reference_comparison']
                != historical_native_ecs_private['reference_comparison']):
            raise ValueError('S05 historical paired native ECS private outcomes differ')
    if set(historical_native_ecs_private_pair[0]['process_ids']) & set(
            historical_native_ecs_private_pair[1]['process_ids']):
        raise ValueError('S05 historical native ECS private process identity reused')
    verify_group(ROOT, historical_native_ecs_private_paths,
                 'aa537cec533ee871b86b2830dc67a917b828866c3e6ace429a3f14654a9ed081',
                 'S05 previous paired native ECS private-source Rust daemon replay')
    pre_udp_native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-candidate-0fef354-a.json',
        s05 / 'resolver-ecs-private-daemon-candidate-0fef354-b.json',
    ]
    pre_udp_native_ecs_private = [json.loads(path.read_bytes())
                                  for path in pre_udp_native_ecs_private_paths]
    for report in pre_udp_native_ecs_private:
        validate_native_ecs_private_report(report, require_current=False)
        if (report['results'] != historical_native_ecs_private['results']
                or report['reference_comparison']
                != historical_native_ecs_private['reference_comparison']):
            raise ValueError('S05 pre-native-UDP paired ECS private outcomes differ')
    if set(pre_udp_native_ecs_private[0]['process_ids']) & set(
            pre_udp_native_ecs_private[1]['process_ids']):
        raise ValueError('S05 pre-native-UDP private ECS process identity reused')
    verify_group(ROOT, pre_udp_native_ecs_private_paths,
                 'ac56929fc8a9c2ce47286fe28f090143ae87014555af3d2d1536587bf3eae3b9',
                 'S05 pre-native-UDP paired ECS private-source Rust daemon replay')
    pre_ede_native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-candidate-4d936cb-a.json',
        s05 / 'resolver-ecs-private-daemon-candidate-4d936cb-b.json',
    ]
    pre_ede_native_ecs_private = [json.loads(path.read_bytes())
                                  for path in pre_ede_native_ecs_private_paths]
    for report in pre_ede_native_ecs_private:
        validate_native_ecs_private_report(report, require_current=False)
        if report['results'] != historical_native_ecs_private['results']:
            raise ValueError('S05 pre-EDE native ECS private outcomes differ')
    if set(pre_ede_native_ecs_private[0]['process_ids']) & set(
            pre_ede_native_ecs_private[1]['process_ids']):
        raise ValueError('S05 pre-EDE native ECS private process identity reused')
    verify_group(ROOT, pre_ede_native_ecs_private_paths,
                 '8f39c552275a08834c06e561e760b898254b2e42a389ab5a7ed516722dfba930',
                 'S05 pre-EDE native ECS private-source daemon replay')
    pre_final_native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-candidate-e3db628-a.json',
        s05 / 'resolver-ecs-private-daemon-candidate-e3db628-b.json',
    ]
    pre_final_native_ecs_private = [json.loads(path.read_bytes())
                                    for path in pre_final_native_ecs_private_paths]
    for report in pre_final_native_ecs_private:
        validate_native_ecs_private_report(report, require_current=False)
        if report['results'] != historical_native_ecs_private['results']:
            raise ValueError('S05 pre-positive-EDE native ECS private outcomes differ')
    if set(pre_final_native_ecs_private[0]['process_ids']) & set(
            pre_final_native_ecs_private[1]['process_ids']):
        raise ValueError('S05 pre-positive-EDE native ECS private process identity reused')
    verify_group(ROOT, pre_final_native_ecs_private_paths,
                 '61c11654dd4cb27b0b9e03cf3f5fee5706cf4ffd7236b680cad413f466d7bc11',
                 'S05 pre-positive-EDE native ECS private-source daemon replay')
    pre_scope_native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-pre-scope-a.json',
        s05 / 'resolver-ecs-private-daemon-pre-scope-b.json',
    ]
    pre_scope_native_ecs_private = [json.loads(path.read_bytes())
                                    for path in pre_scope_native_ecs_private_paths]
    for report in pre_scope_native_ecs_private:
        validate_native_ecs_private_report(report, require_current=False)
    if (set(pre_scope_native_ecs_private[0]['process_ids'])
            & set(pre_scope_native_ecs_private[1]['process_ids'])):
        raise ValueError('S05 pre-scope native private ECS process identity reused')
    verify_group(ROOT, pre_scope_native_ecs_private_paths,
                 'cabdb4b970805bb1be39722f095c4fca9e2b53c13c89bf79e18c9d0589565b26',
                 'S05 pre-scope native private ECS daemon replay')
    native_ecs_private_paths = [
        s05 / 'resolver-ecs-private-daemon-candidate-a.json',
        s05 / 'resolver-ecs-private-daemon-candidate-b.json',
    ]
    compare_native_ecs_private(*native_ecs_private_paths, require_current=False)
    native_ecs_private_reports = [json.loads(path.read_bytes())
                                  for path in native_ecs_private_paths]
    for report in native_ecs_private_reports:
        validate_native_ecs_private_report(report, require_current=False)
    if set(native_ecs_private_reports[0]['process_ids']) & set(native_ecs_private_reports[1]['process_ids']):
        raise ValueError('S05 historical native ECS private-source process identity reused')
    current_native_ecs_private = native_ecs_private_reports[0]
    if (current_native_ecs_private['results'] != historical_native_ecs_private['results']
            or current_native_ecs_private['reference_comparison']
            != historical_native_ecs_private['reference_comparison']):
        raise ValueError('S05 historical native ECS private-source outcomes differ from earlier replay')
    verify_group(ROOT, native_ecs_private_paths,
                 'a7cb800ae65f4a5ffb5edca6f0ea3c3cefa092e303a11485381c9e7f678cf637',
                 'S05 historical native ECS private-source Rust daemon replay')
    cache_observation_path = s05 / 'resolver-ecs-private-cache-observation.json'
    cache_observation = json.loads(cache_observation_path.read_bytes())
    verify_group(ROOT, [cache_observation_path],
                 '15880b36ecab87a5011843ac2d2d26fe7ac58bc5fce5261c6e6c9a531bc79e62',
                 'S05 historical private-source cache publication observation')
    if subprocess.run(
            ['git', 'merge-base', '--is-ancestor', cache_observation['source_commit'],
             current_native_ecs_private['provenance']['source_commit']], cwd=ROOT, check=False).returncode != 0:
        raise ValueError('S05 private ECS cache observation source is not an ancestor of the candidate replay')
    if cache_observation['input_sha256'] != current_native_ecs_private['provenance']['input_sha256']:
        raise ValueError('S05 private ECS cache observation input differs from candidate replay')
    if cache_observation['original_reference_sha256'] != current_native_ecs_private['provenance']['original_reference_sha256']:
        raise ValueError('S05 private ECS cache observation reference differs from candidate replay')
    pool_path = 'crates/tdns-resolver/src/pool.rs'
    observer_path = cache_observation['observer']['source']
    source_commit = cache_observation['source_commit']
    clean_pool = subprocess.check_output(['git', 'show', f'{source_commit}:{pool_path}'], cwd=ROOT)
    observer = subprocess.check_output(['git', 'show', f'{source_commit}:{observer_path}'], cwd=ROOT)
    publication = b'            sender.send_replace(Some(result));'
    instrumented_publication = (
        b'            let snapshot = observe_cache(&state, &self.key, self.limits);\n'
        + b'            sender.send_replace(Some(result));\n'
        + b'            drop(state);\n'
        + b'            eprintln!("synthetic-cache {snapshot}");'
    )
    if clean_pool.count(publication) != 1:
        raise ValueError('S05 private ECS cache observer publication point changed')
    instrumented_pool = clean_pool.replace(publication, instrumented_publication) + b'\n' + observer
    if hashlib.sha256(clean_pool).hexdigest() != cache_observation['observer']['clean_pool_sha256']:
        raise ValueError('S05 private ECS clean pool source digest changed')
    if hashlib.sha256(observer).hexdigest() != cache_observation['observer']['source_sha256']:
        raise ValueError('S05 private ECS observer source digest changed')
    if hashlib.sha256(instrumented_pool).hexdigest() != cache_observation['observer']['instrumented_pool_sha256']:
        raise ValueError('S05 private ECS instrumented pool source digest changed')
    expected_cache_scenarios = [
        'private_socket_no_client_ecs', 'explicit_private_client_ecs', 'public_socket_no_client_ecs'
    ]
    if ([row['name'] for row in cache_observation['scenarios']] != expected_cache_scenarios
            or cache_observation['process_count'] != 3
            or len({row['process_id'] for row in cache_observation['scenarios']}) != 3
            or cache_observation['controls_rejected'] != 4
            or not cache_observation['pinned_reference_replay_passed']):
        raise ValueError('S05 private ECS cache observer process or replay controls changed')
    comparison = cache_observation['comparison']
    if (not comparison['process_sets_disjoint'] or not comparison['typed_outcomes_equal']
            or comparison['stock_outcome_sha256'] != comparison['instrumented_outcome_sha256']
            or comparison['stock_daemon_sha256'] != cache_observation['stock_daemon_sha256']
            or comparison['instrumented_daemon_sha256']
            != cache_observation['observer']['instrumented_daemon_sha256']
            or set(comparison['instrumented_process_ids'])
            != {row['process_id'] for row in cache_observation['scenarios']}
            or set(comparison['stock_process_ids']) & set(comparison['instrumented_process_ids'])):
        raise ValueError('S05 private ECS stock and instrumented daemon comparison changed')
    for row in cache_observation['scenarios']:
        if (row['peer_requests'] != [1, 0] or not row['exact_cache_entry']
                or row['scoped_entries'] != 0 or row['client_source_prefix'] is not None
                or row['upstream_ecs_prefix'] is not None or row['failure_cached']
                or row['flight_active']):
            raise ValueError(f"S05 private ECS native cache publication changed: {row['name']}")
    print('S05 historical native ECS private-source replay matched six captured daemon outcomes; historical 27c2296 publication probes confirmed unscoped cache entries in three UDP scenarios.')
    private_publication = s05 / 'resolver-ecs-private-publication-67341aa.json'
    verify_group(ROOT, [private_publication], 'e0bf37f2bcd00baedd6bb64e6136c41dbed19a20d3fdc383c6b448e598dfa5c4',
                 'S05 private-source ECS wire and cache publications')
    verify_private_cache(json.loads(private_publication.read_bytes()))
    print('S05 private ECS matched 12 daemon trials and six process-bound cache publications at 67341aa.')

    historical_benchmark_input = s05 / 'resolver-ecs-benchmark-source-two-client-inputs.json'
    historical_benchmark_reference = s05 / 'resolver-ecs-benchmark-source-two-client-reference.json'
    historical_benchmark_native_paths = [
        s05 / 'resolver-ecs-benchmark-source-native-two-client-a.json',
        s05 / 'resolver-ecs-benchmark-source-native-two-client-b.json',
    ]
    historical_benchmark_original = json.loads(historical_benchmark_reference.read_bytes())
    historical_benchmark_native = [json.loads(path.read_bytes())
                                   for path in historical_benchmark_native_paths]
    if (historical_benchmark_original['input_sha256']
            != hashlib.sha256(historical_benchmark_input.read_bytes()).hexdigest()
            or historical_benchmark_original['comparison']['peer_requests'] != [1, 0]
            or len(set(historical_benchmark_original['process_ids'])) != 2
            or len(historical_benchmark_original['controls_rejected']) != 8):
        raise ValueError('S05 historical two-client Benchmarking source observations changed')
    for report in [historical_benchmark_original, *historical_benchmark_native]:
        build = report.get('build') or report['provenance']
        verify_historical_source(build, 'S05 historical Benchmarking')
    if (set(historical_benchmark_native[0]['process_ids'])
            & set(historical_benchmark_native[1]['process_ids'])
            or any(report['provenance']['original_sha256']
                   != hashlib.sha256(historical_benchmark_reference.read_bytes()).hexdigest()
                   or report['result']['scenario']['peer_requests'] != [1, 0]
                   or report['result'] != historical_benchmark_native[0]['result']
                   for report in historical_benchmark_native)):
        raise ValueError('S05 historical native two-client Benchmarking source pair changed')
    verify_group(ROOT, [historical_benchmark_input, historical_benchmark_reference],
                 'a95b8048eea063dcb1434ba38232f6f80ff484d286a5cd83c64bb10e62f4b562',
                 'S05 historical original two-client Benchmarking source capture')
    verify_group(ROOT, historical_benchmark_native_paths,
                 'cdcaf8e915473f7d74a837d72c53684eee843e990b651982160086bf6d660cd0',
                 'S05 historical native two-client Benchmarking source pair')
    benchmark_input_path = s05 / 'resolver-ecs-benchmark-source-inputs.json'
    benchmark_reference_path = s05 / 'resolver-ecs-benchmark-source-reference.json'
    benchmark_reference = json.loads(benchmark_reference_path.read_bytes())
    validate_ecs_benchmark_source_reference(benchmark_reference)
    verify_group(ROOT, [benchmark_input_path, benchmark_reference_path],
                 'cb40208d1743eeaf27ceeaa4c35f068357acfe4a9a4c0ea2892749f1d3666564',
                 'S05 original disjoint Benchmarking source capture')
    pre_final_native_benchmark_paths = [
        s05 / 'resolver-ecs-benchmark-source-native-candidate-ca6c742-a.json',
        s05 / 'resolver-ecs-benchmark-source-native-candidate-ca6c742-b.json',
    ]
    pre_final_native_benchmark = [json.loads(path.read_bytes())
                                  for path in pre_final_native_benchmark_paths]
    for report in pre_final_native_benchmark:
        validate_native_ecs_benchmark_source_report(report, require_current=False)
    if (set(pre_final_native_benchmark[0]['process_ids'])
            & set(pre_final_native_benchmark[1]['process_ids'])
            or pre_final_native_benchmark[0]['result'] != pre_final_native_benchmark[1]['result']):
        raise ValueError('S05 pre-positive-EDE native Benchmarking source pair changed')
    verify_group(ROOT, pre_final_native_benchmark_paths,
                 '9a4da9fd4aaaa323e5e6a3f42b0481bd4c320a22679dca33beeac4e9df790e9d',
                 'S05 pre-positive-EDE native Benchmarking source pair')
    pre_scope_native_benchmark_paths = [
        s05 / 'resolver-ecs-benchmark-source-native-pre-scope-a.json',
        s05 / 'resolver-ecs-benchmark-source-native-pre-scope-b.json',
    ]
    pre_scope_native_benchmark = [json.loads(path.read_bytes())
                                  for path in pre_scope_native_benchmark_paths]
    for report in pre_scope_native_benchmark:
        validate_native_ecs_benchmark_source_report(report, require_current=False)
    if (set(pre_scope_native_benchmark[0]['process_ids'])
            & set(pre_scope_native_benchmark[1]['process_ids'])):
        raise ValueError('S05 pre-scope native Benchmarking source process identity reused')
    verify_group(ROOT, pre_scope_native_benchmark_paths,
                 '0be368db46ffdeb2e2ac4b726e5b96d7f30040536acaae6e12598542ec6d246e',
                 'S05 pre-scope native Benchmarking source pair')
    native_benchmark_paths = [
        s05 / 'resolver-ecs-benchmark-source-native-candidate-a.json',
        s05 / 'resolver-ecs-benchmark-source-native-candidate-b.json',
    ]
    compare_native_ecs_benchmark_source(*native_benchmark_paths,
                                        require_current=False, expected_do=True)
    native_benchmark_reports = [json.loads(path.read_bytes()) for path in native_benchmark_paths]
    for report in native_benchmark_reports:
        validate_native_ecs_benchmark_source_report(report, require_current=False,
                                                    expected_do=True)
    if set(native_benchmark_reports[0]['process_ids']) & set(native_benchmark_reports[1]['process_ids']):
        raise ValueError('S05 historical native Benchmarking source process identity reused')
    verify_group(ROOT, native_benchmark_paths,
                 'cd0a74f51268b24049ff9375c871f8804e54b0a5179e4152d3014cdabad59a71',
                 'S05 historical native disjoint Benchmarking source pair')
    print('S05 original Benchmarking source capture partitioned two /24 ranges, while historical Rust withheld inferred ECS and shared one unscoped answer across them; current stock/observer cache observations are checked separately below.')
    benchmark_distinct_original_paths = [
        s05 / 'resolver-ecs-benchmark-distinct-inputs.json',
        s05 / 'resolver-ecs-benchmark-distinct-reference.json',
    ]
    validate_ecs_benchmark_distinct_reference(
        json.loads(benchmark_distinct_original_paths[1].read_bytes()))
    verify_group(ROOT, benchmark_distinct_original_paths,
                 'b2ef6d27a68a9a61d057008af3560d1e7c83fd37d3fd48edb4a4acb81daef2a7',
                 'S05 source-dependent original Benchmarking ECS answer pair')
    benchmark_distinct_native_paths = [
        s05 / 'resolver-ecs-benchmark-distinct-native-a.json',
        s05 / 'resolver-ecs-benchmark-distinct-native-b.json',
    ]
    benchmark_distinct_pair_path = s05 / 'resolver-ecs-benchmark-distinct-native-pair.json'
    benchmark_distinct_pair = compare_native_ecs_benchmark_distinct(
        *benchmark_distinct_native_paths, require_current=False, expected_do=True)
    if benchmark_distinct_pair != json.loads(benchmark_distinct_pair_path.read_bytes()):
        raise ValueError('S05 source-dependent Benchmarking ECS pair result changed')
    verify_group(ROOT, [*benchmark_distinct_native_paths, benchmark_distinct_pair_path],
                 '301237ed2f5ff9e98ce291849344b76b0dd8baffbc71e18c1d884b9dded4ea65',
                 'S05 source-dependent native Benchmarking ECS answer pair')
    print('S05 source-dependent Benchmarking peer returned A85 to the original disjoint client and A84 to Rust after inferred ECS was withheld; privacy policy approval remains open.')
    return native_route_current
