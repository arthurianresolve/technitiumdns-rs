"""Repeat the pinned ResolverReply stale trials with independent answer and reset TTLs."""

import argparse
import gzip
import json
import os
from pathlib import Path
import resource
import subprocess

from compare_policy_lists import read_capture, require
from compare_resolver_stale import compare, negative_controls
from stale_ttl_cases import PINS, ROOT, original, sha


RUNNER = 'tools/reference/ResolverReply'
MANIFEST = 'evidence/s00/review-2026-12-15/reproduction.json'
ASSEMBLIES = 'evidence/s04/core-wire-reference.json'
PROFILES = ((0, 10), (7, 10), (7, 15), (300, 10), (301, 10), (86400, 10), (86401, 10))
REJECTION = "System.ArgumentOutOfRangeException: Serve stale answer TTL cannot be higher than 5 minutes. Recommended value is 30 seconds. (Parameter 'ServeStaleAnswerTtl')"


def committed(commit, name):
    return subprocess.check_output(['git', 'show', commit + ':' + name], cwd=ROOT)


def inputs(commit):
    runner = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--', RUNNER],
                                     cwd=ROOT, text=True).splitlines()
    paths = [*runner, MANIFEST, ASSEMBLIES, *PINS,
             *('tools/reference/' + name + '.py' for name in ('capture_original_stale_ttl', 'stale_ttl_cases',
               'compare_resolver_stale', 'compare_policy_lists', 'policy_report_wire', 'replay_resolver_service'))]
    return {path: sha(committed(commit, path)) for path in paths}


def build(private, output, commit, files):
    dotnet = private / 'dotnet/dotnet'
    os.environ.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(private / 'cli'),
                      NUGET_PACKAGES=str(private / 'packages'), DOTNET_CLI_TELEMETRY_OPTOUT='1',
                      DOTNET_NOLOGO='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false')
    require(subprocess.check_output([dotnet, '--version'], text=True).strip() == '10.0.405', 'SDK differs')
    for repo, expected in [('DnsServer', '9c16176002f17d88a255180d2668169411dc39e7'),
                           ('TechnitiumLibrary', 'e977ca5c56e0eda080b17fcd6eb4291c108be7db')]:
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=private / repo,
                                        text=True).strip() == expected, 'reference revision differs')
    source = output / 'source'
    source.mkdir()
    for path in files:
        if path.startswith(RUNNER + '/'):
            (source / Path(path).name).write_bytes(committed(commit, path))
    with (output / 'build.log').open('wb') as log:
        subprocess.run([dotnet, 'build', 'ResolverReply.csproj', '-c', 'Release', '-p:RestoreLockedMode=true',
                        '-p:Deterministic=true', '-p:EnableSourceLink=false', f'-p:PathMap={source}=/_/project',
                        f'-p:ReferenceBin={private}/DnsServer/DnsServerCore/bin/Release', '-o', output / 'bin'],
                       cwd=source, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120)
    require(not (output / 'bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded dependency copied')
    return dotnet, output / 'bin/ResolverReply.dll'


def capture(private, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    files = inputs(commit)
    require(all(sha((ROOT / path).read_bytes()) == digest for path, digest in files.items()),
            'reference capture sources changed')
    dotnet, runner = build(private, output, commit, files)
    binary = sha(runner.read_bytes())
    spec, _ = original()
    outer = os.readlink('/proc/self/ns/net')
    rows = []
    for ttl, retry in PROFILES:
        current = dict(spec, stale_answer_ttl=ttl, expiry_reset_ttl=retry)
        folder = output / f'{ttl}-{retry}'
        folder.mkdir()
        path = folder / 'inputs.json'
        path.write_text(json.dumps(current, sort_keys=True))
        runs = []
        for label in ('a', 'b'):
            config = folder / label
            config.mkdir()
            result = subprocess.run(['unshare', '-Urn', 'sh', '-ec', 'ip link set lo up; exec "$@"', 'sh',
                                     dotnet, runner, outer, ROOT / MANIFEST, ROOT / ASSEMBLIES, path, config, '--stale'],
                                    cwd=folder, capture_output=True, timeout=25)
            raw = folder / (label + '.jsonl')
            raw.write_bytes(result.stdout)
            (folder / (label + '.stderr')).write_bytes(result.stderr)
            if ttl > 300:
                require(result.returncode != 0 and not result.stdout and REJECTION in result.stderr.decode(),
                        'original TTL range rejection differs')
                runs.append(dict(exit_code=result.returncode, rejection=REJECTION))
            else:
                require(result.returncode == 0 and not result.stderr, 'original stale TTL capture failed')
                runs.append(read_capture(raw))
        if ttl <= 300:
            result = compare(*runs, current)
            negative_controls(*runs, current)
            result['processes'] = [metadata['process'] for metadata, _ in runs]
        else:
            result = dict(rejections=runs)
        rows.append(dict(ttl=ttl, retry=retry, input_sha256=sha(path.read_bytes()), result=result))
        print(ttl, retry, 'checked', flush=True)
    require(binary == sha(runner.read_bytes()) and all(sha((ROOT / p).read_bytes()) == d for p, d in files.items()),
            'reference runner or capture source changed')
    report = dict(schema=1, source_commit=commit, sources=files, runner_sha256=binary, rows=rows)
    data = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
    (output / 'original.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.private.resolve(), args.output.resolve())
