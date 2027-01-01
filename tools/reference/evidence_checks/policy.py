"""S04 policy, forwarding and feed observations."""

import hashlib
import json
from compare import ROOT
from verify_feed_transitions import verify as verify_feed_transitions
from verify_feed_automatic import verify as verify_feed_automatic
from verify_feed_periodic_edits import verify as verify_feed_periodic_edits
from reviewed_evidence import verify_group, verify_s04_decisions, verify_s04_refresh
from compare_advanced_wire import (
    validate_handoff,
    validate_report_modes,
    validate_wire as validate_advanced_wire,
)
from compare_cname_policy import validate_cname
from compare_forwarding import validate_forwarding
from compare_policy_check_time import validate_report as validate_check_time_report
from compare_policy_refresh import validate_reviewed_refresh
from compare_policy_report import validate_reports
from compare_policy_selector import validate_selectors
from compare_policy_wire import validate_packets


def verify(*, require_current_feed=True):
    folder = ROOT / 'evidence/s00'
    s04 = ROOT / 'evidence/s04'
    reproduction = json.loads((folder / 'review-2026-12-15/reproduction.json').read_text())
    core = {name: reproduction['build_sha256'][name] for name in ('DnsServerCore', 'TechnitiumLibrary.Net')}
    policy_reports = []
    for inputs_name, report_name in (
        ('list-inputs.json', 'list-parser-reference.json'),
        ('list-refresh-inputs.json', 'list-refresh-reference.json'),
        ('core-wire-inputs.json', 'core-wire-reference.json'),
        ('core-report-inputs.json', 'core-report-reference.json'),
        ('core-report-mode-inputs.json', 'core-report-mode-reference.json'),
        ('advanced-select-inputs.json', 'advanced-select-reference.json'),
        ('advanced-select-ipv6-inputs.json', 'advanced-select-ipv6-reference.json'),
        ('advanced-wire-inputs.json', 'advanced-wire-reference.json'),
        ('advanced-regex-inputs.json', 'advanced-regex-reference.json'),
        ('advanced-report-inputs.json', 'advanced-report-reference.json'),
        ('advanced-report-mode-inputs.json', 'advanced-report-mode-reference.json'),
    ):
        inputs_bytes = (s04 / inputs_name).read_bytes()
        inputs = json.loads(inputs_bytes)
        report = json.loads((s04 / report_name).read_text())
        if hashlib.sha256(inputs_bytes).hexdigest() != report['input_sha256']:
            raise ValueError(f'S04 input digest mismatch: {inputs_name}')
        assemblies = report['provenance']['assemblies']
        by_name = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in assemblies}
        if len(assemblies) != 4 or len(by_name) != 4 or any(by_name.get(name) != sha for name, sha in core.items()):
            raise ValueError(f'S04 loaded assembly identity mismatch: {report_name}')
        policy_reports.append((inputs, report))

    (
        (parse_inputs, parse_report),
        (refresh_inputs, refresh_report),
        (wire_inputs, wire_report),
        (report_inputs, core_reports),
        (core_report_mode_inputs, core_report_modes),
        (selector_inputs, selector_report),
        (selector_ipv6_inputs, selector_ipv6_report),
        (advanced_wire_inputs, advanced_wire_report),
        (advanced_regex_inputs, advanced_regex_report),
        (advanced_report_inputs, advanced_reports),
        (advanced_report_mode_inputs, advanced_report_modes),
    ) = policy_reports
    if any(report['provenance'] != parse_report['provenance'] for _, report in policy_reports[1:]):
        raise ValueError('S04 capture provenance differs')
    if [row['variant'] for row in parse_report['variants']] != list(parse_inputs['variants']):
        raise ValueError('S04 parser fixtures are incomplete')
    for variant in parse_report['variants']:
        requested = parse_inputs['variants'][variant['variant']].encode()
        if variant['case_id'] != parse_inputs['case'] or variant['feed_sha256'] != hashlib.sha256(requested).hexdigest():
            raise ValueError('S04 parser fixture input differs')
        if [row['name'] for row in variant['observations']] != parse_inputs['queries']:
            raise ValueError('S04 parser fixture membership is incomplete')
    validate_reviewed_refresh(refresh_report, refresh_inputs)
    validate_check_time_report(json.loads((s04 / 'list-check-time-observations.json').read_text()),
                               refresh_inputs, refresh_report)
    validate_packets(wire_report['packets'], wire_inputs)
    validate_reports(core_reports['reports'], report_inputs)
    validate_reports(core_report_modes['reports'], core_report_mode_inputs)
    validate_selectors(selector_report['selections'], selector_inputs)
    validate_selectors(selector_ipv6_report['selections'], selector_ipv6_inputs)
    validate_advanced_wire(advanced_wire_report['packets'], advanced_wire_inputs)
    validate_advanced_wire(advanced_regex_report['packets'], advanced_regex_inputs)
    validate_advanced_wire(advanced_reports['packets'], advanced_report_inputs)
    validate_handoff(advanced_reports['packets'], advanced_report_inputs)
    validate_advanced_wire(advanced_report_modes['packets'], advanced_report_mode_inputs)
    validate_report_modes(advanced_report_modes['packets'], advanced_report_mode_inputs)
    print('S04 input digests, pinned assembly identities, parser cases, refresh states, core and Advanced Blocking packets, reports and selectors agree.')
    print('S04 per-feed HTTP timing windows agree with the frozen refresh baseline; internal per-feed check clocks remain unverified.')

    forwarding_input = (s04 / 'forwarding-inputs.json').read_bytes()
    forwarding_report = json.loads((s04 / 'forwarding-reference.json').read_text())
    if hashlib.sha256(forwarding_input).hexdigest() != forwarding_report['input_sha256']:
        raise ValueError('S04 forwarding input digest mismatch')
    original = forwarding_report['provenance']['assemblies']
    forwarding_assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in original}
    blocking_assemblies = {
        row['identity'].split(', ', 1)[0]: row['sha256'] for row in parse_report['provenance']['assemblies']
    }
    expected = {
        **core,
        'DnsServerCore.ApplicationCommon': blocking_assemblies['DnsServerCore.ApplicationCommon'],
        'AdvancedForwardingApp': 'bbceb861a835a54d0257ec27345e9eba6e155fba9c3814d551512ef5c6523806',
    }
    if len(original) != 4 or forwarding_assemblies != expected:
        raise ValueError('S04 forwarding assembly identity mismatch')
    if validate_forwarding(forwarding_report['observations'], json.loads(forwarding_input)) != forwarding_report['impact']:
        raise ValueError('S04 forwarding impact differs')
    print('S04 original forwarding selection and route-only impact match the locked inputs.')

    for variant in ('single-label', 'adguard', 'adguard-schemes', 'rule-edges',
                    'config-startup', 'config-domains', 'route-decisions', 'multi-pattern'):
        inputs = (s04 / f'forwarding-{variant}-inputs.json').read_bytes()
        report = json.loads((s04 / f'forwarding-{variant}-reference.json').read_text())
        if hashlib.sha256(inputs).hexdigest() != report['input_sha256']:
            raise ValueError(f'S04 forwarding input digest mismatch: {variant}')
        if report['provenance'] != forwarding_report['provenance']:
            raise ValueError(f'S04 forwarding provenance differs: {variant}')
        if validate_forwarding(report['observations'], json.loads(inputs)) != report['impact']:
            raise ValueError(f'S04 forwarding impact differs: {variant}')
    print('S04 original forwarding order, rule edges, multi-pattern entries, startup and AdGuard reload observations match the locked inputs.')

    for case, expected in (
        ('cname', core),
        ('cname-advanced', {**core, **blocking_assemblies}),
    ):
        cname_input = (s04 / f'{case}-inputs.json').read_bytes()
        cname_report = json.loads((s04 / f'{case}-reference.json').read_text())
        if hashlib.sha256(cname_input).hexdigest() != cname_report['input_sha256']:
            raise ValueError(f'S04 CNAME policy input digest mismatch: {case}')
        cname_provenance = cname_report['provenance']
        cname_assemblies = cname_provenance['assemblies']
        if len(cname_assemblies) != len(expected) or {
            row['identity'].split(', ', 1)[0]: row['sha256'] for row in cname_assemblies
        } != expected:
            raise ValueError(f'S04 CNAME policy assembly identity mismatch: {case}')
        if cname_provenance['observation_ms'] != 50:
            raise ValueError(f'S04 CNAME policy observation window differs: {case}')
        validate_cname(cname_report['packets'], json.loads(cname_input))
    print('S04 original Core and Advanced Blocking CNAME chains, client questions and upstream observations match the locked inputs.')

    # Same order and filenames as the S04 acceptance digest. Keep prior reviews reproducible.
    fixture_paths = [p for pattern in ('*-inputs.json', '*-reference.json') for p in sorted(s04.glob(pattern))]
    verify_group(ROOT, fixture_paths, '6e37faa67f8f2174fae2be01981f7d2c852f86a83652a58e362c716317fcca1c',
                 'S04 reviewed fixture set')
    verify_s04_refresh(ROOT, verify_s04_decisions(ROOT),
                       require_current_feed=require_current_feed)
    print(verify_feed_transitions())
    print(verify_feed_automatic())
    print(verify_feed_periodic_edits(trigger='periodic', require_current=False),
          'S04 periodic feed evidence verified against its pinned capture source; '
          'current-input requalification remains a separate gate.')
    print('S04 test builds reproduced 13 pairs. The release feed checks reproduced four additional pairs.')
    return core, blocking_assemblies, forwarding_report
