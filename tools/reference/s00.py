#!/usr/bin/env python3
"""Development-only pinned reference build/capture. Offline comparison uses compare.py."""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.reference'
OUT = WORK / 'evidence'
PINS = {'TechnitiumLibrary': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
        'DnsServer': '9c16176002f17d88a255180d2668169411dc39e7'}
NAMES = ['TechnitiumLibrary', 'TechnitiumLibrary.IO', 'TechnitiumLibrary.Net',
         'TechnitiumLibrary.ByteTree', 'TechnitiumLibrary.Security.OTP']
ENV = dict(os.environ, DOTNET_ROOT=str(WORK / 'dotnet'), DOTNET_CLI_HOME=str(WORK / 'cli'),
           NUGET_PACKAGES=str(WORK / 'packages'), DOTNET_CLI_TELEMETRY_OPTOUT='1',
           DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1', DOTNET_NOLOGO='1')
DOTNET = str(WORK / 'dotnet/dotnet')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def run(args, cwd=ROOT, ok=True):
    result = subprocess.run(list(map(str, args)), cwd=cwd, env=ENV, capture_output=True)
    with (OUT / 'commands.jsonl').open('a') as log:
        log.write(json.dumps({'argv': list(map(str, args)), 'cwd': str(cwd),
                              'exit': result.returncode, 'stdout': result.stdout.decode(errors='replace'),
                              'stderr': result.stderr.decode(errors='replace')}) + '\n')
    if ok and result.returncode:
        raise RuntimeError(f'{args}: exit {result.returncode}; see {OUT}/commands.jsonl')
    return result


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify_sources():
    source = {}
    for name, pin in PINS.items():
        path = WORK / name
        require(run(['git', 'rev-parse', 'HEAD'], path).stdout.decode().strip() == pin, f'wrong revision: {name}')
        require(not run(['git', 'diff', 'HEAD', '--'], path).stdout, f'tracked changes: {name}')
        source[name] = {'commit': pin, 'tree': run(['git', 'rev-parse', 'HEAD^{tree}'], path).stdout.decode().strip()}
    with (ROOT / 'technitiumdns-rs/Technitium-Rust-File-Audit.tsv').open(encoding='utf-8', newline='') as stream:
        ledger = list(csv.DictReader(stream, delimiter='\t'))
    verified = set()
    for row in ledger:
        name = row['repository'].split('/')[-1]
        if name not in PINS:
            continue
        require(row['commit'] == PINS[name], f'ledger pin differs: {name}')
        path = WORK / name / row['path']
        require(run(['git', 'hash-object', path]).stdout.decode().strip() == row['git_blob_sha'],
                f'source blob mismatch: {path}')
        require(path not in verified, f'duplicate source entry: {path}')
        verified.add(path)
    require(len(verified) == 576, 'incomplete pinned source ledger')
    source['ledger_blobs_verified'] = len(verified)
    return source


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # Never overwrite earlier observations, including failed builds.
    if (OUT / 'commands.jsonl').exists():
        raise RuntimeError('archive .reference/evidence before another execution')
    source = verify_sources()
    write(OUT / 'sources.json', source)
    (OUT / 'dotnet-info.txt').write_bytes(run([DOTNET, '--info']).stdout)
    version = run([DOTNET, '--version']).stdout.decode().strip()
    require(version == '10.0.405', f'unexpected SDK: {version}')
    write(WORK / 'global.json', {'sdk': {'version': version, 'rollForward': 'disable'}})
    frozen_locks = ROOT / 'evidence/s00/locks'
    if frozen_locks.exists():
        for path in frozen_locks.rglob('packages.lock.json'):
            target = WORK / path.relative_to(frozen_locks)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    # SourceLink embeds the absolute checkout in the PDB and changes the DLL identity.
    flags = ['-c', 'Release', '-p:Platform=AnyCPU', '-p:Deterministic=true', '-p:EnableSourceLink=false',
             '-p:RestorePackagesWithLockFile=true', '-p:RestoreLockedMode=true',
             '-p:PathMap=' + str(WORK) + '=/_/reference%2C' + str(ROOT / 'tools/reference/Runner') + '=/_/runner']
    projects = [WORK / 'TechnitiumLibrary' / name / (name + '.csproj') for name in NAMES]
    projects.append(WORK / 'DnsServer/DnsServerCore/DnsServerCore.csproj')
    for project in projects:
        run([DOTNET, 'build', project, *flags, '-t:Rebuild'], WORK)
    before = {str(p): digest(p) for p in (WORK / 'TechnitiumLibrary/bin').glob('*.dll')}
    before[str(WORK / 'DnsServer/DnsServerCore/bin/Release/DnsServerCore.dll')] = digest(WORK / 'DnsServer/DnsServerCore/bin/Release/DnsServerCore.dll')
    for project in projects:
        run([DOTNET, 'build', project, *flags, '--no-restore', '-t:Rebuild'], WORK)
    after = {p: digest(Path(p)) for p in before}
    write(OUT / 'rebuild.json', {'scope': 'same SDK, dependencies and absolute build directory; full Rebuild, no restore',
                                'matched': sum(before[p] == after[p] for p in before), 'before': before, 'after': after})
    require(before == after, 'clean rebuild changed assembly digests')
    assembly = []
    server_bin = WORK / 'DnsServer/DnsServerCore/bin/Release'
    for name in NAMES:
        path = WORK / 'TechnitiumLibrary/bin' / (name + '.dll')
        copied = server_bin / path.name
        require(digest(path) == digest(copied), f'server assembly copy differs: {name}')
        assembly.append({'name': name, 'path': str(path.relative_to(WORK)), 'sha256': digest(path),
                         'server_copy': str(copied.relative_to(WORK)), 'server_sha256': digest(copied)})
    resolved = run([DOTNET, 'msbuild', projects[-1], '-t:ResolveReferences', '-p:Configuration=Release',
                    '-p:Platform=AnyCPU', '-getItem:ReferencePath'], WORK)
    (OUT / 'resolved-references.json').write_bytes(resolved.stdout)
    refs = json.loads(resolved.stdout)['Items']['ReferencePath']
    for entry in assembly:
        matches = [r for r in refs if Path(r['Identity']).name == entry['name'] + '.dll']
        require(len(matches) == 1, f"expected one resolved reference for {entry['name']}")
        require(digest(Path(matches[0]['Identity'])) == entry['sha256'],
                f"resolved reference differs: {entry['name']}")
        entry['resolved_path'] = matches[0]['Identity']
    overflow = run([DOTNET, 'msbuild', projects[2], '-p:Configuration=Release', '-p:Platform=AnyCPU',
                    '-getProperty:CheckForOverflowUnderflow'], WORK).stdout.decode().strip()
    require(overflow == 'false', f'unexpected overflow setting: {overflow}')
    manifest = {'schema': 1, 'source': source, 'sdk': version, 'flags': flags,
                'library_checked_arithmetic': False, 'assemblies': assembly,
                'server': {'path': str((server_bin / 'DnsServerCore.dll').relative_to(WORK)),
                           'sha256': digest(server_bin / 'DnsServerCore.dll')}}
    write(WORK / 'build.json', manifest)
    write(OUT / 'build.json', manifest)
    runner = ROOT / 'tools/reference/Runner/Runner.csproj'
    runner_flags = [*flags, '-p:ReferenceBin=' + str(WORK / 'TechnitiumLibrary/bin'),
                    '-p:IncludeSourceRevisionInInformationalVersion=false']
    run([DOTNET, 'build', runner, *runner_flags], WORK)
    dll = runner.parent / 'bin/Release/net10.0/Runner.dll'
    manifest['runner_sha256'] = digest(dll)
    run([DOTNET, 'build', runner, *runner_flags, '--no-restore', '-t:Rebuild'], WORK)
    require(digest(dll) == manifest['runner_sha256'], 'runner rebuild changed assembly digest')
    write(OUT / 'build.json', manifest)
    seeds = ROOT / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl'
    for label in ('a', 'b'):
        captured = run([DOTNET, dll, WORK / 'build.json', seeds, OUT / f'process-{label}.json'])
        (OUT / f'capture-{label}.jsonl').write_bytes(captured.stdout)
    a, b = [json.loads((OUT / f'process-{label}.json').read_text()) for label in ('a', 'b')]
    require(all(type(p['process_id']) is int and p['process_id'] > 0 for p in (a, b))
            and a['process_id'] != b['process_id'], 'expected two distinct capture processes')
    bad = json.loads((WORK / 'build.json').read_text())
    next(e for e in bad['assemblies'] if e['name'] == 'TechnitiumLibrary.Net')['sha256'] = '0' * 64
    write(WORK / 'bad-build.json', bad)
    rejection = run([DOTNET, dll, WORK / 'bad-build.json', seeds, OUT / 'rejected-process.json'], ok=False)
    require(rejection.returncode and not rejection.stdout
            and b'assembly SHA-256 mismatch: TechnitiumLibrary.Net.dll' in rejection.stderr,
            'assembly mismatch control did not fail as expected')
    require(not (OUT / 'rejected-process.json').exists(), 'assembly mismatch control emitted provenance')
    write(OUT / 'assembly-control.json', {'rejected': True, 'exit': rejection.returncode,
                                          'stdout_bytes': len(rejection.stdout), 'before_capture': True})
    result = run([sys.executable, ROOT / 'tools/reference/compare.py', seeds,
                  OUT / 'capture-a.jsonl', OUT / 'capture-b.jsonl'])
    (OUT / 'comparison.json').write_bytes(result.stdout)
    inventory()
    run([sys.executable, ROOT / 'tools/check_api_plan.py', '--server', WORK / 'DnsServer'])
    print(f'S00 execution completed: {OUT}. Review pending.')


def inventory():
    components = [
        {'type': 'framework', 'name': 'Microsoft.NETCore.App', 'version': '10.0.16'},
        {'type': 'framework', 'name': 'Microsoft.AspNetCore.App', 'version': '10.0.16'},
        {'type': 'application', 'name': 'dotnet-sdk', 'version': '10.0.405'}]

    licenses = []
    for name, pin in PINS.items():
        license_file = WORK / name / 'LICENSE'
        licenses.append({'name': name, 'path': str(license_file.relative_to(WORK)),
                         'sha256': digest(license_file), 'review': 'upstream licence text; no legal approval claimed'})
        components.append({'type': 'library', 'name': name, 'version': pin,
                           'purl': f'pkg:github/TechnitiumSoftware/{name}@{pin}'})
    for filename in ('LICENSE.txt', 'ThirdPartyNotices.txt'):
        path = WORK / 'dotnet' / filename
        licenses.append({'name': 'dotnet-sdk/' + filename, 'sha256': digest(path)})
    used = {}
    for tree in ('TechnitiumLibrary', 'DnsServer'):
        for path in (WORK / tree).rglob('project.assets.json'):
            obj = json.loads(path.read_text())
            for key, value in obj['libraries'].items():
                if value['type'] == 'package':
                    used[key] = value
    for key, value in sorted(used.items()):
        name, version = key.split('/')
        folder = WORK / 'packages' / name.lower() / version
        nuspec = next(folder.glob('*.nuspec'))
        xml = ET.parse(nuspec)
        license_node = next((e for e in xml.iter() if e.tag.split('}')[-1] == 'license'), None)
        license_value = license_node.text if license_node is not None else 'NOASSERTION'
        entry = {'name': name, 'version': version, 'nuspec_sha256': digest(nuspec),
                 'license_type': license_node.get('type') if license_node is not None else None,
                 'license': license_value, 'package_sha512': value.get('sha512'),
                 'license_files': []}
        if entry['license_type'] == 'file':
            path = folder / license_value
            entry['license_files'].append({'path': license_value, 'sha256': digest(path)})
        licenses.append(entry)
        components.append({'type': 'library', 'name': name, 'version': version,
                           'purl': f'pkg:nuget/{name}@{version}',
                           'hashes': [{'alg': 'SHA-256', 'content': digest(nuspec)}],
                           'properties': [{'name': 'hash-scope', 'value': 'NuGet nuspec metadata'}]})
    write(OUT / 'licenses.json', licenses)
    write(OUT / 'sbom.cdx.json', {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
                                 'metadata': {'component': {'type': 'application', 'name': 'S00-reference-build', 'version': '0.7'}},
                                 'components': components})
    locks = OUT / 'locks'
    locks.mkdir(exist_ok=True)
    for tree in PINS:
        for path in (WORK / tree).rglob('packages.lock.json'):
            target = locks / tree / path.relative_to(WORK / tree)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)


if __name__ == '__main__':
    main()
