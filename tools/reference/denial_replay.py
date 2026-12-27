"""Common source, build and archive checks for the three signed Q040 schedules."""

import gzip
import json
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import BUILD_SHA, FOLDER, ROOT, sha
from native_stock_build import validate as validate_stock
from runtime_source import objects

CAPTURE = 'a7330b6f5d464a352272f6fbd762f3308f0cf8ea'
PREVIOUS = ROOT / 'evidence/s05/denial-corpus-647fc959'
PREVIOUS_BUILD = '3e99c69eaa77f48622fb3906d58cabc75aa6c0e9640f6c998367622c3669948c'


def pinned(path, digest):
    raw = path.read_bytes()
    require(sha(raw) == digest, f'denial evidence digest differs: {path.name}')
    return json.loads(gzip.decompress(raw) if path.suffix == '.gz' else raw)


def check_capture(record, inputs, require_current, *, baseline=None):
    require(type(require_current) is bool, 'denial qualification mode must be boolean')
    commit = baseline or CAPTURE
    require(record['source_commit'] == commit and same_record(record['schema'], 1) and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'),
            'denial capture identity differs')
    if baseline:
        build = pinned(PREVIOUS / 'build.json', PREVIOUS_BUILD)
    else:
        build = pinned(FOLDER / 'build.json', BUILD_SHA)
        validate_stock(build, require_current=require_current)
    require(build['runtime_source']['objects'] == objects(ROOT, commit),
            'denial capture and daemon runtime differ')
    bound = {p: sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) for p in inputs}
    require(record['sources'] == bound, 'denial capture sources differ')
    if require_current and not baseline:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in bound.items()),
                'denial capture inputs changed')
    return build
