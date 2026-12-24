#!/usr/bin/env python3
"""Report changed inputs for registered campaigns without granting replay credit."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / 'evidence/campaign-inputs.json'


def git(root, *args):
    return subprocess.check_output(['git', '--literal-pathspecs', *args], cwd=root)


def revision(root, ref):
    return git(root, 'rev-parse', '--verify', ref + '^{commit}').decode().strip()


def paths(items):
    if not isinstance(items, list) or not items:
        raise ValueError('each campaign needs explicit input paths')
    for path in items:
        if (not isinstance(path, str) or not path or path.startswith(('/', ':'))
                or any(part in ('', '.', '..') for part in path.split('/'))):
            raise ValueError('input paths must be literal repository-relative paths')
    return items


def changed_names(root, *args):
    return sorted(set(p.decode() for p in git(root, *args).split(b'\0') if p))


def assess(root, registry, candidate='HEAD', *, working_tree=True):
    if registry.get('schema') != 1 or not isinstance(registry.get('campaigns'), list):
        raise ValueError('unsupported campaign registry')
    candidate = revision(root, candidate)
    results = []
    seen = set()
    for campaign in registry['campaigns']:
        name = campaign['id']
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError('campaign IDs must be unique nonempty strings')
        seen.add(name)
        inputs = paths(campaign['inputs'])
        baseline = revision(root, campaign['baseline'])
        missing = [path for path in inputs if path != '.cargo'
                   and not git(root, 'ls-tree', baseline, '--', path)
                   and not git(root, 'ls-tree', candidate, '--', path)
                   and not (working_tree and (root / path).exists())]
        changed = changed_names(root, 'diff', '--name-only', '-z', baseline, candidate,
                                '--', *inputs)
        uncommitted = []
        if working_tree:
            # Compare directly with the selected commit, including staged changes.
            uncommitted = changed_names(root, 'diff', '--name-only', '-z', candidate,
                                        '--', *inputs)
            uncommitted += changed_names(root, 'ls-files', '--others',
                                         '--exclude-standard', '-z', '--', *inputs)
            # An ignored Cargo configuration still changes how a build is produced.
            uncommitted += changed_names(root, 'ls-files', '--others', '--ignored',
                                         '--exclude-standard', '-z', '--', '.cargo')
        results.append({
            'id': name, 'slice': campaign['slice'], 'cases': campaign['cases'],
            'baseline': baseline, 'candidate': candidate, 'changed': changed,
            'uncommitted': sorted(set(uncommitted)), 'missing_inputs': missing,
            'checker': campaign['checker'],
            'status': 'requalification_required' if changed or uncommitted or missing else 'unchanged_inputs',
        })
    return {'schema': 1, 'candidate': candidate, 'working_tree_checked': working_tree,
            'campaigns': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', type=Path, default=REGISTRY)
    parser.add_argument('--candidate', default='HEAD')
    parser.add_argument('--committed-only', action='store_true')
    parser.add_argument('--require-unchanged', action='store_true')
    args = parser.parse_args()
    try:
        report = assess(ROOT, json.loads(args.registry.read_text()), args.candidate,
                        working_tree=not args.committed_only)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'Cannot assess campaign inputs: {error}\n')
    print(json.dumps(report, indent=2))
    return int(args.require_unchanged and any(
        c['status'] != 'unchanged_inputs' for c in report['campaigns']))


if __name__ == '__main__':
    sys.exit(main())
