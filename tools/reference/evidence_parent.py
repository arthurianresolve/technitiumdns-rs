"""Versioned references to committed development-only build reports."""

import hashlib
import json
from pathlib import Path
import re

from compare_policy_lists import require

SELF = 'tools/reference/evidence_parent.py'


def reference(root, path):
    relative = Path(path)
    if relative.is_absolute():
        relative = relative.relative_to(root)
    value = dict(path=relative.as_posix(), sha256=hashlib.sha256((root / relative).read_bytes()).hexdigest())
    return checked(root, value)


def checked(root, value):
    require(type(value) is dict and set(value) == {'path', 'sha256'} and type(value['path']) is str and
            type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']) is not None,
            'build parent reference malformed')
    path = Path(value['path']); target = root / path
    require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == value['path'] and
            path.parts[:1] == ('evidence',) and path.name == 'report.json' and target.is_file() and
            target.resolve().is_relative_to((root / 'evidence').resolve()) and
            hashlib.sha256(target.read_bytes()).hexdigest() == value['sha256'], 'build parent reference changed')
    return dict(value)


def references(root, value, defaults):
    if value is None:
        return {name: reference(root, path) for name, path in defaults.items()}
    require(type(value) is dict and set(value) == set(defaults), 'build parent roles differ')
    return {name: checked(root, item) for name, item in value.items()}


def source_paths(base, values):
    if values is None:
        return base
    return tuple(dict.fromkeys((*base, SELF, *(value['path'] for value in values.values()))))


def load_build(root, value, manifest):
    value = checked(root, value)
    require(manifest.get(value['path']) == value['sha256'], 'build parent differs from committed source manifest')
    record = json.loads((root / value['path']).read_bytes())
    require(type(record) is dict and type(record.get('build')) is dict, 'build parent record missing build metadata')
    return record['build']
