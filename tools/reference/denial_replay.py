"""Common source, build and archive checks for the three signed Q040 schedules."""

import gzip
import json
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import BUILD_SHA, CANDIDATE, FOLDER, ROOT, sha
from native_stock_build import validate as validate_stock
from runtime_source import objects

PRIOR_BUILD_SHA = '3a9f52718c44c56f0a71c4aada98833dd7f184feb434c6bd4b40808f293e6d8a'
CAPTURE = '2a8d8bb182911181df12d7da728e62c053fbf895'
PRIOR_CORPUS = '830ca55dab211cce26deb3f6f8f6c2d6b1599f25'
PRIOR_BOUNDS = 'aaa6cdc3c66dbbe1ce011c0be2989c7ab3713140'
ARCHIVED_CAPTURES = {
    PRIOR_CORPUS: (FOLDER / 'build.json', PRIOR_BUILD_SHA),
    PRIOR_BOUNDS: (FOLDER / 'build.json', PRIOR_BUILD_SHA),
    'a7330b6f5d464a352272f6fbd762f3308f0cf8ea': (
        ROOT / 'evidence/s05/denial-corpus-8564f04e/build.json',
        'fb1dab0615287e0b9a940d5e22037c8e4d0ca1526a815c5935f04ee9028bcc18'),
}
PREVIOUS = ROOT / 'evidence/s05/denial-corpus-647fc959'
PREVIOUS_BUILD = '3e99c69eaa77f48622fb3906d58cabc75aa6c0e9640f6c998367622c3669948c'


def pinned(path, digest):
    raw = path.read_bytes()
    require(sha(raw) == digest, f'denial evidence digest differs: {path.name}')
    return json.loads(gzip.decompress(raw) if path.suffix == '.gz' else raw)


def check_capture(record, inputs, require_current, *, baseline=None, producer=None):
    require(type(require_current) is bool, 'denial qualification mode must be boolean')
    # Only explicitly pinned producers can supply historical comparisons.
    archived = (ARCHIVED_CAPTURES.get(record['source_commit'])
                if not require_current and baseline is None else None)
    commit = record['source_commit'] if archived else baseline or producer or CAPTURE
    require(record['source_commit'] == commit and same_record(record['schema'], 1) and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'),
            'denial capture identity differs')
    if baseline:
        build = pinned(PREVIOUS / 'build.json', PREVIOUS_BUILD)
    elif archived:
        build = pinned(*archived)
        validate_stock(build, require_current=False)
    else:
        build = pinned(CANDIDATE / 'build.json', BUILD_SHA)
        validate_stock(build, require_current=require_current)
    require(build['runtime_source']['objects'] == objects(ROOT, commit),
            'denial capture and daemon runtime differ')
    bound = {p: sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) for p in inputs}
    require(record['sources'] == bound, 'denial capture sources differ')
    if require_current and not baseline:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in bound.items()),
                'denial capture inputs changed')
    return build
