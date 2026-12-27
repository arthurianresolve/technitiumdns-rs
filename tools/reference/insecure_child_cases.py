"""Frozen ordinary insecure-child inputs and their project-owned dependencies."""

import ast
import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05/insecure-child-control'
INPUTS = FOLDER / 'inputs.json'
INPUTS_SHA = '49cb86236535bc2d1e7514b17d7e2b7a07fb40c492f5c7baf4e6c9df4bbd7c63'
SOURCE_ROOTS = ('tools/reference/capture_insecure_child.py',)
DATA = ('evidence/s05/insecure-child-control/inputs.json',
        'evidence/s05/RFC8198-REVIEW-CORPUS.json')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    raw = INPUTS.read_bytes()
    require(sha(raw) == INPUTS_SHA, 'insecure-child inputs changed')
    data = json.loads(raw)
    corpus = ROOT / DATA[1]
    require(sha(corpus.read_bytes()) == data['corpus_sha256'], 'insecure-child corpus changed')
    return data


def sources(commit, *, current):
    """Bind transitive local Python imports without inheriting another campaign's build."""
    paths = set(subprocess.check_output(
        ['git', 'ls-tree', '-r', '--name-only', commit, '--', 'tools/reference'],
        cwd=ROOT, text=True).splitlines())
    pending = list(SOURCE_ROOTS)
    result = {}
    while pending:
        path = pending.pop()
        if path in result:
            continue
        raw = subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)
        result[path] = sha(raw)
        for node in ast.walk(ast.parse(raw, filename=path)):
            modules = ([node.module] if isinstance(node, ast.ImportFrom) and node.module
                       else [alias.name for alias in node.names] if isinstance(node, ast.Import) else [])
            for module in modules:
                candidate = 'tools/reference/' + module.split('.')[0] + '.py'
                if candidate in paths and candidate not in result:
                    pending.append(candidate)
    for path in DATA:
        result[path] = sha(subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT))
    if current:
        require(all(sha((ROOT / path).read_bytes()) == digest for path, digest in result.items()),
                'insecure-child producer or dependency changed')
    return dict(sorted(result.items()))


def orders(plan):
    for order in plan['orders']:
        yield order, plan['profiles'][::-1] if order['reverse'] else plan['profiles']
