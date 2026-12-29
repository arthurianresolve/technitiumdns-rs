#!/usr/bin/env python3
"""Report changed inputs for registered campaigns without granting replay credit.

Campaigns can use ``exclude_inputs`` for incidental files under broad input
directories. An exact input entry remains authoritative and cannot be excluded.
"""

import argparse
from functools import cache
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = 'evidence/campaign-inputs.json'
REGISTRY = ROOT / REGISTRY_PATH


def git(root, *args):
    return subprocess.check_output(['git', '--literal-pathspecs', *args], cwd=root)


def revision(root, ref):
    return git(root, 'rev-parse', '--verify', '--quiet', '--end-of-options', ref + '^{commit}').decode().strip()


def paths(items, *, required=True, reject_globs=False):
    if not isinstance(items, list):
        raise ValueError('campaign paths must be literal repository-relative paths')
    if required and not items:
        raise ValueError('each campaign needs explicit input paths')
    for path in items:
        if (not isinstance(path, str) or not path or path.startswith(('/', ':'))
                or any(part in ('', '.', '..') for part in path.split('/'))
                or (reject_globs and any(character in path for character in '*?[]'))):
            raise ValueError('input paths must be literal repository-relative paths')
    return items


def only_self_baseline_changed(root, baseline, candidate, campaign):
    """Recognize a committed update of this campaign's own registry pointer.

    A campaign covering the entire evidence directory also covers the registry
    that names its replay. Require exact agreement on all other registry data.
    Working-tree edits are always reported separately.
    """
    before = git(root, 'show', f'{baseline}:{REGISTRY_PATH}')
    after = git(root, 'show', f'{candidate}:{REGISTRY_PATH}')
    original = json.loads(before)
    rows = [row for row in original['campaigns'] if row['id'] == campaign['id']]
    if len(rows) != 1 or campaign['baseline'] != baseline:
        return False
    old = rows[0].get('baseline')
    if not isinstance(old, str) or old == baseline:
        return False
    rows[0]['baseline'] = baseline
    # Other campaigns may share the old baseline. Match the exact row first,
    # then require the two files to differ only in that one string.
    if rows[0] != campaign or original != json.loads(after):
        return False
    old_token, new_token = json.dumps(old).encode(), json.dumps(baseline).encode()
    offset = before.find(old_token)
    while offset >= 0:
        if before[:offset] + new_token + before[offset + len(old_token):] == after:
            return True
        offset = before.find(old_token, offset + len(old_token))
    return False


def assess(root, registry, candidate='HEAD', *, working_tree=True):
    if registry.get('schema') != 1 or not isinstance(registry.get('campaigns'), list):
        raise ValueError('unsupported campaign registry')

    # Share immutable Git data within this assessment only. Include tree
    # entries so a directory input is checked just as literally as a file.
    @cache
    def resolve(ref):
        return revision(root, ref)

    @cache
    def tracked(commit):
        return set(git(root, 'ls-tree', '-r', '-t', '--name-only', '-z', commit).split(b'\0'))

    # Read each diff once, including both sides of renames. Apply literal
    # file/directory boundaries below so overlapping campaigns share Git work.
    @cache
    def names(*args):
        return frozenset(p.decode(errors='surrogateescape') for p in git(root, *args).split(b'\0') if p)

    @cache
    def changes(commit, *other):
        return names('diff', '--name-only', '--no-renames', '-z', commit, *other, '--')

    candidate = resolve(candidate)
    results = []
    seen = set()
    for campaign in registry['campaigns']:
        name = campaign['id']
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError('campaign IDs must be unique nonempty strings')
        seen.add(name)
        inputs = paths(campaign['inputs'])
        excluded = paths(campaign.get('exclude_inputs', []), required=False,
                         reject_globs=True)
        files = set(inputs)
        prefixes = tuple(path + '/' for path in inputs)
        if len(set(excluded)) != len(excluded):
            raise ValueError(f'campaign exclusions must be unique: {name}')
        for path in excluded:
            if path in files:
                raise ValueError(f'campaign input cannot be excluded: {path}')
            if not any(path.startswith(prefix) for prefix in prefixes):
                raise ValueError(f'excluded path is outside campaign input directories: {path}')
        baseline = resolve(campaign['baseline'])
        missing = [path for path in inputs if path != '.cargo'
                   and path.encode() not in tracked(candidate)
                   and path.encode() not in tracked(baseline)
                   and not (working_tree and (root / path).exists())]
        excluded_prefixes = tuple(path + '/' for path in excluded)

        def selected(paths):
            return {
                path for path in paths
                if (path in files or path.startswith(prefixes))
                and (path in files or (path not in excluded
                                       and not path.startswith(excluded_prefixes)))
            }

        changed = sorted(selected(changes(baseline, candidate))) if baseline != candidate else []
        self_update = (REGISTRY_PATH in changed and REGISTRY_PATH.encode() in tracked(baseline)
                       and REGISTRY_PATH.encode() in tracked(candidate)
                       and only_self_baseline_changed(root, baseline, candidate, campaign))
        if self_update:
            changed.remove(REGISTRY_PATH)
        uncommitted = []
        if working_tree:
            # Compare directly with the selected commit, including staged changes.
            dirty = selected(changes(candidate))
            new = selected(names('ls-files', '--others', '--exclude-standard', '-z', '--'))
            # An ignored Cargo configuration still changes how a build is produced.
            ignored = names('ls-files', '--others', '--ignored', '--exclude-standard', '-z',
                            '--', '.cargo')
            uncommitted = sorted(dirty | new | ignored)
        results.append({
            'id': name, 'slice': campaign['slice'], 'cases': campaign['cases'],
            'baseline': baseline, 'candidate': candidate, 'changed': changed,
            'uncommitted': uncommitted, 'missing_inputs': missing,
            'checker': campaign['checker'],
            **({'baseline_update': REGISTRY_PATH} if self_update else {}),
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
