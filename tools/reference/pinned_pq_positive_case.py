"""Positive algorithm interoperability against the pinned original server."""

import hashlib
import itertools
import json
from pathlib import Path
import subprocess

from replay_resolver_service import require
from zero_coexist_original import runner_overlay


ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/pinned-pq-positive/inputs.json'
SOURCES = (INPUT, 'tools/reference/pinned_pq_positive_case.py', 'tools/reference/capture_pinned_pq_positive.py',
           'tools/reference/independent_positive_dnssec.py',
           'tools/reference/zero_coexist_original.py', 'tools/reference/reference_runner_files.py',
           'tools/reference/runtime_source.py', 'tools/reference/replay_resolver_service.py',
           'tools/reference/observe_s05_cache.py', 'tools/reference/s05_cache_observer.rs',
           'tools/reference/signed_zero_denial_original.cs',
           'evidence/s00/review-2026-12-15/reproduction.json', 'evidence/s04/core-wire-reference.json')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_input', 'parent_reference'):
        require(hashlib.sha256((ROOT / spec[key]).read_bytes()).hexdigest() == spec[key + '_sha256'],
                'pinned positive algorithm parent changed')
    parent = json.loads((ROOT / spec['parent_input']).read_bytes())
    require(all(spec[key] == parent[key] for key in ('queries', 'first_id', 'udp_limit', 'observation_ms')),
            'pinned positive algorithm common client schedule differs')
    return spec


def profiles(spec):
    return itertools.product(spec['scenarios'], spec['repeats'])


def source_paths(commit):
    spec = load_spec()
    runner = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
                                     'tools/reference/ResolverValidation'], cwd=ROOT, text=True).splitlines()
    return [*SOURCES, spec['parent_input'], spec['parent_reference'], *runner]


def runner_source(source):
    source = runner_overlay(source)
    before = 'if (!ecsTrial || iterative)'
    require(source.count(before) == 1, 'positive original external-observer guard changed')
    source = source.replace(before, 'if (iterative)')
    before = 'new { process = Environment.ProcessId, scenario, validation, assemblies,'
    require(source.count(before) == 1, 'positive original identity anchor changed')
    return source.replace(before, '''new { process = Environment.ProcessId,
    runtime = Environment.Version.ToString(),
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    scenario, validation, assemblies,''')
