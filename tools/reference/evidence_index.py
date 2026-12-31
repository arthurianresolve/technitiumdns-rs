"""Keep evidence links and dated replay results consistent across the slice guides.

The verifier selections can advance before a complete replay is published.
Show those producers separately from the commit tested by the archived run.
"""

import argparse
import json
import os
import re
import subprocess

from evidence_freshness import REGISTRY, ROOT
import feed_replays
import native_integration_evidence
import s03_cohort
import verify_dnscrypt_resources
import verify_forwarder_trials
import verify_s05_signed_ecs_current
import verify_s05_integrated_authority_current
import verify_vm108_cache


EVIDENCE = ROOT / 'evidence'
INDEX = EVIDENCE / 'README.md'
CHECKPOINT = EVIDENCE / 'material-improvements/REQUALIFICATION-CHECKPOINT.md'
# The configured-route Q046 verifier runs outside the campaign registry.
SLICE_REPORTS = {
    'material-improvements/Q046-NATIVE-SOCKETS.md': (
        ('Q046 configured routes', 'Q046 DNSCrypt'), ('q046-dnscrypt-ownership',)),
    's03/EXIT.md': (('S03 transport inventory',), ('transport-inventory',)),
    's04/feed-status/README.md': (('S04 policy feed',), ('s04-policy-feed',)),
    's05/COMPATIBILITY-ADJUDICATION.md': (
        ('S05 integrated forwarding',), ('integrated-forwarder', 's05-followups')),
    's06/EXIT.md': (('S06 routing and referrals',), ('authority-routing',)),
}
RESULTS = {'passed', 'failed', 'missing_inputs', 'requalification_required', 'unqualified'}
INPUT_STATES = {'unchanged_inputs', 'requalification_required', 'missing_inputs'}


def selected_reports():
    """Use the verifier selections, since the registry also contains archived inputs."""
    comparison = EVIDENCE / 'material-improvements/candidate-resource-comparison.json'
    dnscrypt = verify_dnscrypt_resources.FOLDER
    inventory = s03_cohort.CURRENT / 'summary.json'
    forwarding = verify_forwarder_trials.FOLDER / 'build.json'
    requalification = EVIDENCE / 's05/integrated-forwarder-current-source-requalification.json'
    signed_ecs = verify_s05_signed_ecs_current.FOLDER / 'builds.json'
    signed_authority = verify_s05_integrated_authority_current.FOLDER / 'build.json'
    authority = native_integration_evidence.FOLDER / 'report.json'
    pressure = verify_vm108_cache.CURRENT.folder / 'report.json'
    feed = feed_replays.CURRENT[0]
    configured = json.loads(comparison.read_bytes())
    feature_build = json.loads((dnscrypt / 'build.json').read_bytes())
    yield 'Q046 configured routes', comparison, configured['candidate_source_commit']
    yield 'Q046 DNSCrypt', dnscrypt / 'manifest.json', feature_build['source_commit']
    yield 'S03 transport inventory', inventory, json.loads(inventory.read_bytes())['source_commit']
    yield 'S04 policy feed', EVIDENCE / f's04/feed-status/decisions-{feed}.json', feed
    yield 'S05 integrated forwarding', forwarding, json.loads(forwarding.read_bytes())['source_commit']
    yield 'S05 current-source requalification', requalification, json.loads(
        requalification.read_bytes())['current_source_commit']
    yield 'S05 current signed ECS matrix', signed_ecs, verify_s05_signed_ecs_current.CAPTURE_COMMIT
    yield 'S05 current signed authority pair', signed_authority, verify_s05_integrated_authority_current.CAPTURE_COMMIT
    yield 'S06 routing and referrals', authority, json.loads(authority.read_bytes())['build']['source_commit']
    yield 'S15 VM108 mixed TTL', pressure, json.loads(pressure.read_bytes())['source_commit']


def render(count, reports):
    """Build the selection table from actual report metadata, independent of replay results."""
    lines = [f'The [registry](campaign-inputs.json) lists **{count} campaigns**.',
             'The configured-route Q046 check runs separately.', '',
             '| Selected report | Producer |', '| --- | --- |']
    for label, path, producer in reports:
        if not re.fullmatch(r'[0-9a-f]{8}(?:[0-9a-f]{32})?', producer) or not path.is_file():
            raise ValueError(f'Invalid producer or missing report for {label}')
        lines.append(f'| [{label}]({path.relative_to(EVIDENCE)}) | `{producer[:8]}` |')
    return lines


def replace_block(text, name, lines):
    """Require one ordered marker pair so a refresh cannot consume historical notes."""
    start, end = f'<!-- {name} -->', f'<!-- end {name} -->'
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
        raise ValueError(f'Expected exactly one {name} block')
    return text.split(start)[0] + '\n'.join([start, '', *lines, '', end]) + text.split(end)[1]


def replay_results(report, campaign_ids):
    """Refuse partial or ambiguous runs, and never infer outcomes from input freshness."""
    if report.get('schema') != 1 or not re.fullmatch(r'[0-9a-f]{40}', report['candidate']):
        raise ValueError('Invalid replay schema or candidate')
    rows = report['campaigns']
    results = {row['id']: row['result'] for row in rows}
    if (not results or len(results) != len(rows) or len(results) != len(campaign_ids)
            or set(results) != set(campaign_ids)):
        raise ValueError('Expected exactly one replay result per registered campaign')
    if not set(results.values()) <= RESULTS:
        raise ValueError('Unknown campaign result')
    inputs = {row['id']: row.get('inputs') for row in rows}
    if not set(inputs.values()) <= INPUT_STATES:
        raise ValueError('Unknown campaign input status')
    return results


def replay_label(result, input_status):
    """Keep stale-input qualification visible beside the checker outcome."""
    label = result.replace('_', ' ')
    if input_status == 'requalification_required' and result != 'requalification_required':
        label += ' (inputs require requalification)'
    return label


def documents():
    """Render one complete publication before writing any file.

    Select the reviewed run explicitly. Sorting replay filenames or using the
    newest commit could select a partial retry or a run for a different build.
    """
    checkpoint = CHECKPOINT.read_text()
    names = re.findall(r'^<!-- published replay: (replay-[a-f0-9]{8}\.json) -->$', checkpoint, re.M)
    if len(names) != 1:
        raise ValueError('Select one published replay in the requalification checkpoint')
    source = CHECKPOINT.with_name(names[0])
    report = json.loads(source.read_bytes())
    registry = json.loads(REGISTRY.read_bytes())['campaigns']
    candidate = report.get('candidate')
    if not isinstance(candidate, str) or not re.fullmatch(r'[0-9a-f]{40}', candidate):
        raise ValueError('Published replay has an invalid candidate revision')
    try:
        historical_registry = json.loads(subprocess.check_output(
            ['git', 'show', f'{candidate}:evidence/campaign-inputs.json'],
            cwd=ROOT, text=True))['campaigns']
    except (subprocess.CalledProcessError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError('Published replay candidate registry is unavailable') from error
    results = replay_results(report, [row['id'] for row in historical_registry])
    input_states = {row['id']: row['inputs'] for row in report['campaigns']}
    short_candidate = candidate[:8]
    if source.name != f'replay-{short_candidate}.json':
        raise ValueError('Published replay filename differs from its candidate')
    selections = list(selected_reports())
    reports = {label: (path, commit) for label, path, commit in selections}
    passed = sum(result == 'passed' for result in results.values())
    for page in (INDEX, CHECKPOINT, *(EVIDENCE / name for name in SLICE_REPORTS)):
        link = f'[Replay at `{short_candidate}`]({os.path.relpath(source, page.parent)})'
        text = page.read_text()
        if page in (INDEX, CHECKPOINT):
            lines = [f'{link} recorded **{passed} of {len(results)} campaigns passing**.']
            if passed != len(results):
                lines.append('')
                lines.extend(f'- `{name}` — **{replay_label(result, input_states[name])}**'
                             for name, result in results.items() if result != 'passed')
            if page == INDEX:
                text = replace_block(text, 'selected reports', render(len(registry), selections))
        else:
            labels, campaigns = SLICE_REPORTS[page.relative_to(EVIDENCE).as_posix()]
            lines = []
            for label in labels:
                path, commit = reports[label]
                lines.append(f'- Selected [{label}]({os.path.relpath(path, page.parent)}) from `{commit[:8]}`.')
            for name in campaigns:
                lines.append(f'- {link} recorded `{name}` as **{results[name].replace("_", " ")}**.')
        yield page, replace_block(text, 'replay status', lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='refresh the generated tables and replay summaries')
    args = parser.parse_args()
    try:
        stale = {page: expected for page, expected in documents() if page.read_text() != expected}
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    if stale and not args.write:
        paths = ', '.join(str(page.relative_to(ROOT)) for page in stale)
        parser.error(f'Stale evidence in {paths}. Run python3 -B tools/reference/evidence_index.py --write')
    for page, expected in stale.items():
        page.write_text(expected)


if __name__ == '__main__':
    main()
