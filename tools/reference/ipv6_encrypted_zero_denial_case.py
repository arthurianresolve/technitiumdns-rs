"""Frozen IPv6 transport extension of the independent encrypted denial campaign."""

import hashlib
import json

import encrypted_zero_denial_case as parent
from replay_resolver_service import require

ROOT = parent.ROOT
INPUT = 'evidence/s05/ipv6-encrypted-zero-denial/inputs.json'
WORKER = 'tools/reference/capture_ipv6_encrypted_zero_denial.py'
profiles = parent.profiles
runner_source = parent.runner_source


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    require(hashlib.sha256((ROOT / extension['parent_inputs']).read_bytes()).hexdigest() ==
            extension['parent_inputs_sha256'], 'IPv6 denial parent inputs changed')
    for original in extension['parent_originals'].values():
        require(hashlib.sha256((ROOT / original['path']).read_bytes()).hexdigest() == original['sha256'],
                'IPv6 denial independent original parent changed')
    return parent.load_spec() | extension


def source_paths(commit):
    return list(dict.fromkeys((*parent.source_paths(commit), INPUT,
                              'tools/reference/ipv6_encrypted_zero_denial_case.py', WORKER,
                              *(row['path'] for row in load_spec()['parent_originals'].values()))))
