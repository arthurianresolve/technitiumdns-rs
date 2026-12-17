#!/usr/bin/env python3
"""Verify independent Advanced Forwarding route-selection observations."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

from compare_policy_lists import read_capture, require


def validate_forwarding(observations, inputs):
    queries = {query['id']: query for query in inputs['queries']}
    adguard = inputs.get('adguard')
    startup_errors = inputs.get('startupErrors', {})
    expected_order = [
        (snapshot, query) for snapshot in inputs['snapshots']
        for query in ([None] if snapshot in startup_errors else queries)
        if adguard is None or query in adguard['stages'][snapshot]['queries']
    ]
    require([(row['snapshot'], row.get('id')) for row in observations] == expected_order, 'forwarding case IDs differ')
    networks = inputs['networkGroupMap']
    targets = {
        (forward['forwarderProtocol'], address, forward['dnssecValidation'])
        for forward in inputs['forwarders'] for address in forward['forwarderAddresses']
    }
    for row in observations:
        snapshot = row['snapshot']
        if snapshot in startup_errors:
            require(row == {'snapshot': snapshot, 'init_error': startup_errors[snapshot]},
                    'forwarding startup error category differs')
            continue
        require(row['public_ecs'] is False, 'shadow ECS changed public ECS')
        local_checks = row.get('local_checks')
        require(type(local_checks) is int and local_checks in (0, 1), 'unexpected local-zone observer count')
        if adguard is not None:
            require(all(type(file.get('loaded')) is bool for file in row['file_loads']),
                    'AdGuard file load status must be a boolean')
        if row['routes'] is None:
            require(all(row[key] is None for key in ('network', 'group', 'rule')), 'fallthrough carries selected-route data')
            continue
        query = queries[row['id']]
        require(query['rd'], 'forwarding response with RD clear')
        require(row['network'] in networks and networks[row['network']] == row['group'], 'unknown forwarding group')
        require(ipaddress.ip_address(query['client']) in ipaddress.ip_network(row['network']), 'selected prefix excludes client')
        require(isinstance(row['rule'], str) and bool(row['routes']), 'incomplete forwarding decision')
        for route in row['routes']:
            require(type(route['validation']) is bool, 'route DNSSEC validation must be a boolean')
            if adguard is None:
                require((route['protocol'], route['forwarder'], route['validation']) in targets,
                        'unexpected forwarding target')
            else:
                require(route['protocol'] in ('Udp', 'Tcp', 'Tls', 'Quic', 'Https')
                        and isinstance(route['forwarder'], str) and route['forwarder'],
                        'invalid AdGuard forwarding target')
                if route['forwarder'].lower().startswith('h3://'):
                    require(route['protocol'] == 'Https', 'H3 endpoint requires the HTTPS discriminator')
    if inputs.get('variant') == 'rule-edges':
        return validate_rule_edges(observations, adguard, queries)
    if inputs.get('variant') == 'config-startup':
        return validate_startup(observations, startup_errors)
    if inputs.get('variant') == 'config-domains':
        return validate_config_domains(observations, startup_errors)
    if inputs.get('variant') == 'route-decisions':
        return validate_route_decisions(observations)
    if inputs.get('variant') == 'multi-pattern':
        return validate_multi_pattern(observations)
    if inputs.get('variant') == 'peer-broadcast':
        return validate_peer_broadcast(observations)
    if inputs.get('variant') == 'adguard-schemes':
        return validate_adguard_schemes(observations, inputs)
    if adguard is not None:
        return validate_adguard(observations, adguard)
    if inputs.get('variant') == 'single-label-order':
        return single_label_impact(observations)
    return impact(observations)


def validate_startup(observations, errors):
    results = {row['id']: row for row in observations if 'id' in row}
    empty = results['empty-target']
    ordinary = results['unmatched']
    require(empty['routes'] is None and empty['local_checks'] == 0,
            'empty target list did not initialize as a fallthrough')
    require(ordinary['rule'] == '*' and ordinary['routes'] and ordinary['local_checks'] == 1,
            'startup positive control did not select the catch-all')
    return {'rejected_configs': errors, 'empty_target_local_checks': empty['local_checks']}


def validate_peer_broadcast(observations):
    rows = {row['snapshot']: row for row in observations}
    require(set(rows) == {'unicast', 'broadcast'}, 'broadcast control snapshots differ')
    for snapshot, endpoint in [('unicast', '127.0.0.1:55301'),
                               ('broadcast', '255.255.255.255:53')]:
        row = rows[snapshot]
        require(row['rule'] == 'guard.example' and row['group'] == 'primary'
                and row['local_checks'] == 0 and row['routes'] == [{
                    'protocol': 'Udp', 'forwarder': endpoint, 'validation': False,
                }], f'broadcast peer admission differs for {snapshot}')
    return {'unicast_route': rows['unicast']['routes'][0]['forwarder'],
            'broadcast_route': rows['broadcast']['routes'][0]['forwarder']}


def validate_config_domains(observations, errors):
    matched = []
    for row in observations:
        if row['snapshot'] in errors:
            continue
        require(row['local_checks'] == 0, 'legacy domains caused a local-zone probe')
        if row['routes'] is not None:
            matched.append([row['snapshot'], row['id'], row['rule']])
    require(matched == [['null-member', 'root', ''], ['number-member', 'number', '17'],
                        ['case-and-duplicates', 'name', 'example.test']],
            'legacy domain shape matches differ')
    return {'rejected_configs': errors, 'matched': matched}


def validate_route_decisions(observations):
    rows = {(row['snapshot'], row['id']): row for row in observations}
    for query in ('remote', 'local'):
        catch = rows['catch-all', query]
        empty = rows['empty-catch-all', query]
        exact = rows['exact', query]
        require(catch['local_checks'] == 1 and (catch['routes'] is None) == (query == 'local')
                and empty['routes'] is None and empty['local_checks'] == 0
                and exact['rule'] == 'xx.x.lab.example.com' and exact['local_checks'] == 0,
                'forwarding suppression control differs')
    winners = {}
    for snapshot, protocol in [('longer', 'Tls'), ('shorter', 'Udp'),
                               ('equal-wildcard', 'Tls'), ('equal-exact', 'Udp')]:
        row = rows[snapshot, 'remote']
        require([route['protocol'] for route in (row['routes'] or [])] == [protocol],
                'forwarding precedence winner differs')
        require(all(row[key] == rows[snapshot, 'local'][key]
                    for key in ('rule', 'network', 'group', 'routes'))
                and row['local_checks'] == rows[snapshot, 'local']['local_checks'] == 0,
                'specific forwarding consulted local authority')
        winners[snapshot] = row['rule']
    return {'catch_all_probes': rows['catch-all', 'local']['local_checks'], 'precedence_winners': winners}


def validate_multi_pattern(observations):
    rows = {(row['snapshot'], row['id']): row for row in observations}
    precedence = {
        'wide-first': ('Udp', '*.x.lab.example.com', 'Tls'),
        'narrow-first': ('Tls', '*.x.lab.example.com', 'Tls'),
        'exact-last': ('Udp', 'a.x.lab.example.com', 'Tcp'),
        'exact-first': ('Tcp', 'a.x.lab.example.com', 'Tcp'),
    }
    for snapshot, (apex_protocol, specific_rule, specific_protocol) in precedence.items():
        expected = [
            ('zone-apex', 'lab.example.com', apex_protocol, 0),
            ('exact-apex', 'x.lab.example.com', 'Udp', 0),
            ('exact-descendant', specific_rule, specific_protocol, 0),
            ('sibling', '*.lab.example.com', 'Udp', 0),
            ('unrelated', '*', 'Udp', 1),
            ('unrelated-local', None, None, 1),
        ]
        for query, rule, protocol, checks in expected:
            row = rows[snapshot, query]
            protocols = tuple(route['protocol'] for route in row['routes'] or ())
            expected_protocols = (protocol,) if protocol is not None else ()
            require((row['rule'], protocols, row['local_checks']) == (rule, expected_protocols, checks),
                    f'multi-pattern selection differs for {snapshot}/{query}')
    return {'verified_snapshots': list(precedence)}


def validate_rule_edges(observations, adguard, queries):
    results = {(row['snapshot'], row['id']): row for row in observations}
    for row in observations:
        files = adguard['stages'][row['snapshot']]['files']
        require(row['file_loads'] == [{'file': source['file'], 'loaded': True} for source in files],
                'rule edge fixture did not load each listed file')
    duplicate = {}
    for order, protocol in [('udp-catch-all-first', 'Udp'), ('tls-catch-all-first', 'Tls')]:
        row = results[order, 'exact-apex']
        require(row['rule'] == '*' and [target['protocol'] for target in (row['routes'] or [])] == [protocol],
                'first duplicate catch-all did not retain its target')
        duplicate[order] = row['routes'][0]['forwarder']
    first = results['file-catch-all-first', 'locally-served']
    exact = results['file-exact-first', 'locally-served']
    require(first['routes'] is None and first['local_checks'] == 1
            and exact['rule'] == 'a' and exact['local_checks'] == 0,
            'AdGuard one-character ordering or local-zone probe differs')
    root = results['root-only', 'root']
    require(root['rule'] == '' and root['routes'], 'empty rule missed the root')
    mixed = results['invalid-and-valid', 'valid-neighbor']
    require(mixed['rule'] == 'valid.lab.example.com', 'invalid configured names suppressed the valid neighbor')
    dotted = results['trailing-dot-configured', 'absolute-name']
    plain = results['unrooted-configured', 'absolute-name']
    require(dotted['rule'] == '*' and dotted['local_checks'] == 1
            and plain['rule'] == 'z.lab.example.com' and plain['local_checks'] == 0,
            'trailing-dot spelling or its control selected the wrong route')
    for query in ('label-at-limit', 'underscore-label', 'slash-label'):
        row = results['label-boundary', query]
        require(row['rule'] == queries[query]['name']
                and row['local_checks'] == 0, 'supported legacy label failed to route')
    for query in ('exact-apex', 'locally-served'):
        row = results['empty-catch-all-with-file', query]
        require(row['routes'] is None and row['local_checks'] == 0, 'empty catch-all probed or fell back to the file')
    return {
        'duplicate_first_targets': duplicate,
        'file_catch_all_first_local_checks': first['local_checks'],
        'file_exact_first_local_checks': exact['local_checks'],
        'mixed_rule': mixed['rule'],
    }


def validate_adguard(observations, adguard):
    reloads = {}
    rejected = set()
    for row in observations:
        snapshot = row['snapshot']
        expected_files = [file['file'] for file in adguard['stages'][snapshot]['files']]
        failed = snapshot.startswith('cold-') or snapshot == 'reload-invalid'
        require([entry['file'] for entry in row['file_loads']] == expected_files
                and all(entry['loaded'] is (not failed) for entry in row['file_loads']),
                'AdGuard file load observations differ')
        if snapshot.startswith('cold-'):
            require(row['routes'] is None and row['local_checks'] == 0,
                    'invalid cold file published an AdGuard route')
            rejected.add(snapshot)
        if (snapshot, row['id']) == ('formats', 'h3'):
            routes = row['routes'] or []
            require(len(routes) == 1 and routes[0]['forwarder'].startswith('h3://'),
                    'H3 endpoint scheme differs')
            require(routes[0]['forwarder'] == 'h3://doh.fixture.example/dns-query',
                    'H3 endpoint spelling differs')
        if snapshot.startswith('reload-'):
            reloads.setdefault(row['id'], {})[snapshot] = (row['rule'], row['routes'], row['local_checks'])
    require(len(rejected) == 5 and len(reloads) == 2, 'AdGuard failure or reload cases are incomplete')
    for stages in reloads.values():
        prior = stages['reload-initial']
        require(prior[1] and prior == stages['reload-invalid'], 'invalid AdGuard update changed the active route')
        require(stages['reload-repaired'][1] and stages['reload-repaired'] != prior,
                'valid AdGuard update failed to activate')
    return {'rejected_cold': sorted(rejected), 'retained_on_invalid': list(reloads), 'changed_on_repair': list(reloads)}


def validate_adguard_schemes(observations, inputs):
    results = {(row['snapshot'], row['id']): row for row in observations}
    adguard = inputs['adguard']
    rejected = set(inputs['endpointRejected'])
    require(rejected <= inputs['snapshots'].keys(), 'unknown rejected endpoint case')
    exclusions = {tuple(case) for case in inputs['normalizedLoopExclusions']}
    require(exclusions <= results.keys(), 'unknown normalized host case')
    h3_endpoints = inputs['expectedH3Endpoints']
    checked_h3 = set()
    for (snapshot, query), row in results.items():
        files = adguard['stages'][snapshot]['files']
        loaded = snapshot not in rejected
        require(row['file_loads'] == [{'file': source['file'], 'loaded': loaded} for source in files],
                'endpoint load observation differs')
        routed = loaded and (query == 'probe' or (snapshot, query) in exclusions)
        require(bool(row['routes']) == routed and row['local_checks'] == int(routed),
                'endpoint route or local-zone observation differs')
        if routed:
            require(row['rule'] == '*' and len(row['routes']) == 1 and row['routes'][0]['validation'],
                    'invalid default endpoint route')
            expected_h3 = adguard['bodies'][files[0]['body']].lower().startswith('h3://')
            actual_h3 = row['routes'][0]['forwarder'].startswith('h3://')
            require(expected_h3 == actual_h3, 'H3 endpoint scheme differs')
            if expected_h3:
                require(row['routes'][0]['forwarder'] == h3_endpoints.get(snapshot),
                        f'H3 endpoint spelling differs for {snapshot}/{query}')
                checked_h3.add(snapshot)
    require(checked_h3 == h3_endpoints.keys(), 'unused H3 endpoint expectation')
    for before, after in [('tls-omitted', 'tls-explicit'), ('https-omitted', 'https-explicit'),
                          ('opaque-uppercase', 'opaque-lowercase'), ('unicode-tls', 'alabel-tls')]:
        require(results[before, 'probe']['routes'] == results[after, 'probe']['routes'],
                'equivalent AdGuard endpoint spelling changed the route')
    return {
        'rejected': sorted(rejected),
        'reference_routes_for_normalized_hosts': [list(case) for case in sorted(exclusions)],
    }


def single_label_impact(observations):
    catch_first = {row['id']: row for row in observations if row['snapshot'] == 'catch-all-first'}
    exact_first = {row['id']: row for row in observations if row['snapshot'] == 'exact-first'}
    fields = ('rule', 'routes', 'local_checks')
    changed = [
        key for key in catch_first
        if any(catch_first[key][field] != exact_first[key][field] for field in fields)
    ]
    require(changed == ['exact-apex', 'exact-descendant', 'locally-served'], 'single-label order changes differ')
    return {'reordered_changes': changed, 'unchanged': len(catch_first) - len(changed)}


def impact(observations):
    def snapshot(name):
        return {row['id']: (row['rule'], row['routes'], row['network']) for row in observations if row['snapshot'] == name}

    before, reversed_order, changed = (snapshot(name) for name in ('declared', 'reversed', 'same-rule-new-route'))
    require(before == reversed_order, 'reversing distinct rules changed forwarding')
    changed_ids = [case for case in before if before[case] != changed[case]]
    require(changed_ids == ['exact', 'descendant'], 'route-only changes differ')
    for case in changed_ids:
        rule, route, network = before[case]
        require((rule, network) == (changed[case][0], changed[case][2]) and route != changed[case][1],
                'the changed route also changed its rule or group')
    return {'reordered_changes': 0, 'route_only': changed_ids, 'unchanged': len(before) - len(changed_ids)}


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    require(first_rows == second_rows, 'original forwarding observations differ')
    # Equal JSON objects can still carry different types, such as 1 and true.
    impact = validate_forwarding(first_rows, inputs)
    validate_forwarding(second_rows, inputs)
    return {'provenance': provenance, 'observations': first_rows, 'impact': impact}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    changed = copy.deepcopy(first)
    if inputs.get('variant') == 'config-startup':
        error = next(row for row in changed[1] if row['snapshot'] == 'unknown-forwarder')
        error['init_error'] = inputs['startupErrors']['missing-forwarders-property']
        reason = 'forwarding startup error category differs'
        description = 'replaced the unknown forwarder error category'
    elif inputs.get('variant') == 'config-domains':
        root = next(row for row in changed[1] if row['snapshot'] == 'null-member' and row['id'] == 'root')
        for field in ('network', 'group', 'rule', 'routes'):
            root[field] = None
        reason = 'legacy domain shape matches differ'
        description = 'treated an array containing null as a null domains property'
    elif inputs.get('variant') == 'route-decisions':
        exact = next(row for row in changed[1] if row['snapshot'] == 'equal-exact' and row['id'] == 'remote')
        last = next(row for row in first[1] if row['snapshot'] == 'equal-wildcard' and row['id'] == 'remote')
        exact['routes'] = last['routes']
        reason = 'forwarding precedence winner differs'
        description = 'replaced the first equal exact rule target with the later target'
    elif inputs.get('variant') == 'multi-pattern':
        row = next(row for row in changed[1] if row['snapshot'] == 'narrow-first' and row['id'] == 'exact-apex')
        wrong = next(row for row in first[1] if row['snapshot'] == 'wide-first' and row['id'] == 'exact-descendant')
        row['rule'], row['routes'] = wrong['rule'], wrong['routes']
        reason = 'multi-pattern selection differs for narrow-first/exact-apex'
        description = 'allowed the narrower wildcard to match its own apex'
    elif inputs.get('variant') == 'peer-broadcast':
        row = next(row for row in changed[1] if row['snapshot'] == 'broadcast')
        row['routes'][0]['forwarder'] = '127.0.0.1:55301'
        reason = 'broadcast peer admission differs for broadcast'
        description = 'replaced the broadcast route with the unicast control'
    elif inputs.get('variant') == 'rule-edges':
        duplicate = next(row for row in changed[1] if row['snapshot'] == 'udp-catch-all-first' and row['id'] == 'exact-apex')
        reversed_order = next(row for row in first[1] if row['snapshot'] == 'tls-catch-all-first' and row['id'] == 'exact-apex')
        duplicate['routes'] = reversed_order['routes']
        reason = 'first duplicate catch-all did not retain its target'
        description = 'replaced the first duplicate catch-all target'
    elif inputs.get('variant') == 'adguard-schemes':
        tls = next(row for row in changed[1] if row['snapshot'] == 'tls-explicit')
        tls['routes'][0]['forwarder'] = 'example.test:443'
        reason = 'equivalent AdGuard endpoint spelling changed the route'
        description = 'replaced the explicit TLS default port'
    elif 'adguard' in inputs:
        repaired = next(row for row in first[1] if row['snapshot'] == 'reload-repaired' and row['id'] == 'lab.example.com')
        invalid = next(row for row in changed[1] if row['snapshot'] == 'reload-invalid' and row['id'] == 'lab.example.com')
        invalid['routes'] = repaired['routes']
        reason = 'invalid AdGuard update changed the active route'
        description = 'invalid reload discarded the retained route'
    elif inputs.get('variant') == 'single-label-order':
        exact = next(row for row in first[1] if row['snapshot'] == 'exact-first' and row['id'] == 'exact-apex')
        suppressed = next(row for row in changed[1] if row['snapshot'] == 'catch-all-first' and row['id'] == 'exact-apex')
        suppressed.update({key: value for key, value in exact.items() if key != 'snapshot'})
        reason = 'single-label order changes differ'
        description = 'suppressed the catch-all order effect'
    else:
        exact = next(row for row in first[1] if row['snapshot'] == 'declared' and row['id'] == 'exact')
        suppressed = next(row for row in changed[1] if row['snapshot'] == 'same-rule-new-route' and row['id'] == 'exact')
        suppressed['routes'] = exact['routes']
        reason = 'route-only changes differ'
        description = 'suppressed route change while keeping its rule'
    controls = [
        (description, (changed, (second[0], changed[1])), reason),
        ('duplicated process', (first, first), 'independent processes'),
    ]
    if inputs.get('variant') == 'adguard-schemes':
        changed_protocol = copy.deepcopy(first)
        h3 = next(row for row in changed_protocol[1] if row['snapshot'] == 'h3-omitted')
        h3['routes'][0]['protocol'] = 'Https3'
        controls.append(('replaced the pinned H3 transport discriminator',
                         (changed_protocol, (second[0], changed_protocol[1])),
                         'invalid AdGuard forwarding target'))
        changed_authority = copy.deepcopy(first)
        h3 = next(row for row in changed_authority[1] if (row['snapshot'], row['id']) == ('h3-uppercase', 'probe'))
        h3['routes'][0]['forwarder'] = 'h3://wrong.fixture.example:5353/dns-query'
        controls.append(('replaced the pinned H3 authority',
                         (changed_authority, (second[0], changed_authority[1])),
                         'H3 endpoint spelling differs'))
    for _, pair, expected in controls:
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = [description for description, _, _ in controls]
    (args.run / 'forwarding-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['observations'])} route-selection observations agreed in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
