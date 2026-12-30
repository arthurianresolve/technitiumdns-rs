"""Source identity and independent-pair checks shared by archived replays."""

import json
import subprocess
from committed_sources import source_digests
from compare import ROOT
from reviewed_evidence import verify_group


def verify_historical_source(build, label):
    """Check each recorded source digest against the build's ancestor commit."""
    commit = build['source_commit']
    if subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                      cwd=ROOT, check=False, capture_output=True).returncode != 0:
        raise ValueError(f'{label} source is not an ancestor')
    expected = build['source_sha256']
    actual = source_digests(ROOT, commit, expected)
    for source, digest in expected.items():
        if actual[source] != digest:
            raise ValueError(f'{label} source blob changed: {source}')


def verify_pre_positive_pair(paths, expected_digest, label, current, outcome_key):
    """Require two distinct processes at one revision to agree with the current replay."""
    verify_group(ROOT, paths, expected_digest, label)
    reports = [json.loads(path.read_bytes()) for path in paths]
    if (reports[0]['process_id'] == reports[1]['process_id']
            or reports[0]['provenance']['source_commit'] !=
            reports[1]['provenance']['source_commit']):
        raise ValueError(f'{label} process or source identity differs')
    for historical in reports:
        verify_historical_source(historical['provenance'], label)
        if (historical[outcome_key] != current[outcome_key]
                or historical['reference_comparison'] != current['reference_comparison']):
            raise ValueError(f'{label} outcome differs from current replay')
