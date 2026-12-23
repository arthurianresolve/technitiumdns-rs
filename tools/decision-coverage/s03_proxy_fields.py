#!/usr/bin/env python3
"""Capture exhausted synthetic PROXY field states on both pinned compilers."""

import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
from s03_proxy_cases import header
from s03_proxy_fields import CASES, TOOLS, EXCERPT, sources, inputs, validate


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not args.replay:
        directory.mkdir(mode=0o700)
    report = dict(schema=1, sources=sources(), inputs=inputs(ROOT), builds={})
    for name, tool in TOOLS.items():
        source = ROOT / f'.reference/rust-{name}-str-iter.rs'
        data = source.read_bytes()
        identity = report['sources'][name]
        if (sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() != identity['blob']
                or digest(source) != identity['sha256']
                or sha256(b''.join(data.splitlines(keepends=True)[641:672])).hexdigest() != EXCERPT):
            raise ValueError('Rust source provenance differs')
        folder = directory / name
        binary = folder / 'probe'
        compiler = Path(subprocess.check_output(['rustup', 'which', '--toolchain', tool, 'rustc'], text=True).strip())
        if not args.replay:
            folder.mkdir(mode=0o700)
            subprocess.run(['rustc', '+' + tool, '--edition=2024', '-C', 'opt-level=2', '--remap-path-prefix',
                            str(ROOT) + '=.', ROOT / 'tools/decision-coverage/s03_proxy_fields.rs', '-o', binary], check=True)
        build = dict(rustc_vv=subprocess.check_output([compiler, '-vV'], text=True),
                     compiler_sha256=digest(compiler), probe_sha256=digest(binary), trials=[])
        arguments = [value for case in CASES for value in (case, header(case).decode('ascii'))]
        for trial in range(2):
            observation = folder / (str(trial) + '.jsonl')
            if not args.replay:
                result = subprocess.run([binary, *arguments], capture_output=True, check=True, text=True)
                if result.stderr:
                    raise ValueError('unexpected field-probe diagnostic')
                observation.write_text(result.stdout)
            build['trials'].append([json.loads(line) for line in observation.read_text().splitlines()])
        report['builds'][name] = build
    validate(ROOT, report)
    target = directory / 'proxy-fields.json'
    data = json.dumps(report, indent=2) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('PROXY exhausted-field proof replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
