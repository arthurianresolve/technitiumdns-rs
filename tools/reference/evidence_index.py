"""List the reports selected for replay without granting runtime qualification."""

import argparse
import json
import re

from evidence_freshness import REGISTRY, ROOT
import feed_replays
import native_integration_evidence
import s03_cohort
import verify_dnscrypt_resources
import verify_forwarder_trials
import verify_vm108_cache


EVIDENCE = ROOT / 'evidence'
INDEX = EVIDENCE / 'README.md'
START = '<!-- selected reports -->'
END = '<!-- end selected reports -->'


def selected_reports():
    """Use the verifier selections, since the registry also contains archived inputs."""
    comparison = EVIDENCE / 'material-improvements/candidate-resource-comparison.json'
    dnscrypt = verify_dnscrypt_resources.FOLDER
    inventory = s03_cohort.CURRENT / 'summary.json'
    forwarding = verify_forwarder_trials.FOLDER / 'build.json'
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
    yield 'S06 routing and referrals', authority, json.loads(authority.read_bytes())['build']['source_commit']
    yield 'S15 VM108 mixed TTL', pressure, json.loads(pressure.read_bytes())['source_commit']


def render(count, reports):
    lines = [START, '', f'The [registry](campaign-inputs.json) lists **{count} campaigns**.',
             'The configured-route Q046 check runs separately.', '',
             '| Selected report | Producer |', '| --- | --- |']
    for label, path, producer in reports:
        if not re.fullmatch(r'[0-9a-f]{8}(?:[0-9a-f]{32})?', producer) or not path.is_file():
            raise ValueError(f'Invalid producer or missing report for {label}')
        lines.append(f'| [{label}]({path.relative_to(EVIDENCE)}) | `{producer[:8]}` |')
    return '\n'.join([*lines, '', END])


def updated(text):
    """Replace only the delimited selection, keeping review notes and history intact."""
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        raise ValueError('Expected one selected reports block in evidence/README.md')
    count = len(json.loads(REGISTRY.read_bytes())['campaigns'])
    return text.split(START)[0] + render(count, selected_reports()) + text.split(END)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='refresh only the selected reports table')
    args = parser.parse_args()
    text = INDEX.read_text()
    expected = updated(text)
    if text != expected:
        if not args.write:
            parser.error('Stale evidence index. Run python3 -B tools/reference/evidence_index.py --write')
        INDEX.write_text(expected)


if __name__ == '__main__':
    main()
