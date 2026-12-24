"""Qualify the complete original matrix before starting the two-worker candidate replay."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import capture_forwarding_index as capture
import compare_forwarding_index as compare
from compare_policy_lists import require
from forwarding_index_evidence import PROFILES

ROOT = capture.ROOT
WORKERS = 2


def collect(work):
    record = json.loads((work/'build-record.json').read_bytes())
    original = compare.originals(work)
    counts = dict(original_processes=len(original['actors']), original_physical_rows=len(original['physical']),
                  original_selector_rows=sum(len(rows) for rows in original['selectors'].values()))
    require(counts == dict(original_processes=14, original_physical_rows=769, original_selector_rows=480),
            'forwarding-index original controls incomplete')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    sources = capture.source(commit, record['parent'], current=True)
    require(sources == record['source_sha256'], 'forwarding-index producer inputs changed')
    driver = Path(__file__).read_bytes()
    digest = hashlib.sha256(driver).hexdigest()
    command = [sys.executable, '-B', str(ROOT/capture.SELF), '--collect-daemons', str(work), '--workers', str(WORKERS)]
    manifest = dict(schema=1, producer_commit=record['source_commit'], verification_commit=commit,
                    verification_source_sha256=sources, driver_sha256=digest, profiles=PROFILES,
                    workers=WORKERS, command=command, approval='pending independent review', **counts)
    completion = work/'candidate-completion.json'
    require(not completion.exists(), 'forwarding-index completion already exists')
    with (work/'candidate-driver-v2.py').open('xb') as stream:
        stream.write(driver)
    with (work/'candidate-collection-v2.json').open('x') as stream:
        json.dump(manifest, stream, indent=2)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    (work/'candidate-stdout.log').write_text(result.stdout)
    (work/'candidate-stderr.log').write_text(result.stderr)
    result.check_returncode()
    logs = [f'{role}-{suite}-{repeat}.log' for role, suite, repeat in PROFILES]
    require(result.stdout.strip() == repr(logs) and not result.stderr and
            all((work/name).stat().st_size > 0 for name in logs), 'forwarding-index candidate log set differs')
    with completion.open('x') as stream:
        json.dump(dict(exit_code=result.returncode, logs=logs, driver_sha256=digest), stream, indent=2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    collect(parser.parse_args().work.resolve())
