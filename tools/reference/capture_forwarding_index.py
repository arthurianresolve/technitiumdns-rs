"""Build and execute isolated original/index/prior-scan forwarding comparisons."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from capture_process import collect_profiles, run_trial
from compare_authority import provenance
from compare_policy_lists import require
import evidence_parent as parent
import forwarding_index_case as case
import native_stock_build as stock_case
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = case.ROOT
SELF = 'tools/reference/capture_forwarding_index.py'
PROJECT_FILES = {'NativeRoutes': ('Program.cs', 'NativeRoutes.csproj', 'packages.lock.json'),
                 'Forwarding': ('Program.cs', 'Forwarding.csproj')}
SOURCES = (SELF, case.INPUT, case.PROBE, case.ORIGINAL, case.POLICY,
           'tools/reference/forwarding_index_case.py', 'tools/reference/replay_forwarding_index.py',
           'tools/reference/compare_forwarding_index.py',
           'tools/reference/native_stock_build.py', 'tools/reference/evidence_parent.py',
           'tools/reference/runtime_source.py', 'tools/reference/capture_process.py',
           'tools/reference/compare_authority.py', 'tools/reference/compare_native_routes.py',
           'tools/reference/compare_forwarding.py', 'tools/reference/compare_policy_lists.py',
           'tools/reference/policy_report_wire.py', 'tools/reference/replay_authority.py',
           'tools/reference/replay_resolver_service.py', 'tools/reference/compare_resolver_sharing.py',
           'tools/reference/compare_resolver_stale.py',
           'evidence/s06/native-routes-reference.json', 'evidence/s00/review-2026-12-15/reproduction.json',
           'evidence/s04/core-wire-reference.json', 'evidence/s04/forwarding-reference.json',
           *[f'tools/reference/{name}/{file}' for name, files in PROJECT_FILES.items() for file in files],
           *[base + suffix for base in case.FIXTURES for suffix in ('-inputs.json', '-reference.json')])


def source(commit, build_parent, *, current=False):
    paths = dict.fromkeys((*SOURCES, build_parent['path']))
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    result = {path: hashlib.sha256(subprocess.check_output(
        ['git', 'show', f'{commit}:{path}'], cwd=ROOT)).hexdigest() for path in paths}
    require(all(case.sha(ROOT / path) == digest for path, digest in result.items()),
            'forwarding-index source is uncommitted or changed')
    return result


def environment(work):
    paths = json.loads((work / 'paths.json').read_bytes())
    return os.environ | dict(DOTNET_ROOT=str(Path(paths['dotnet']).parent),
        DOTNET_CLI_HOME=str(Path(paths['reference_root']) / 'cli'),
        NUGET_PACKAGES=str(Path(paths['reference_root']) / 'packages'), DOTNET_NOLOGO='1',
        DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false',
        DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true')


def prepare(work, reference_root, app, stock, target):
    import verify_waiter_deadlines as qualified
    require(qualified.verify() == 32, 'forwarding-index stock parent is not qualified')
    ref = parent.reference(ROOT, qualified.FOLDER / 'report.json')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runtime = capture_runtime_source(ROOT, commit); sources = source(commit, ref, current=True)
    stock_meta = stock_case.audit(stock)
    require(parent.load_build(ROOT, ref, sources)['stock'] == stock_meta, 'forwarding-index stock parent differs')
    require(not work.exists(), 'do not overwrite a forwarding-index preparation')
    work.mkdir(parents=True)
    dotnet = reference_root / 'dotnet/dotnet'; reference = reference_root / 'DnsServer/DnsServerCore/bin/Release'
    (work / 'paths.json').write_text(json.dumps(dict(reference_root=str(reference_root), stock=str(stock),
        dotnet=str(dotnet), reference=str(reference), app=str(app)), indent=2) + '\n')
    pins = {row['assembly'].split(',')[0]: row['digest'] for row in provenance('NativeRoutes')['assemblies']}
    require(case.sha(app) == pins['AdvancedForwardingApp'] and all(case.sha(reference / (name + '.dll')) == digest
            for name, digest in pins.items() if name != 'AdvancedForwardingApp'), 'forwarding-index reference binaries differ')
    env = environment(work)
    require(subprocess.check_output([str(dotnet), '--version'], env=env, text=True).strip() == '10.0.405', 'wrong original SDK')
    builds = {}
    for role, name in (('legacy', 'NativeRoutes'), ('original', 'NativeRoutes'), ('reflection', 'Forwarding')):
        folder = work / role; folder.mkdir(); project = folder / 'project'; project.mkdir()
        for file in PROJECT_FILES[name]:
            shutil.copy2(ROOT / 'tools/reference' / name / file, project / file)
        if role == 'original':
            (project / 'Program.cs').write_text(case.original_source((ROOT / case.ORIGINAL).read_text()))
        command = [str(dotnet), 'build', str(project / (name + '.csproj')), '-c', 'Release',
                   '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
                   '-p:ReferenceBin=' + str(reference), '-p:AppBin=' + str(app.parent), '-o', str(folder / 'bin')]
        with (folder / 'build.log').open('w') as log:
            subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        require(not (folder / 'bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded advisory dependency copied')
        for assembly, digest in pins.items():
            require(case.sha(folder / 'bin' / (assembly + '.dll')) == digest, 'original build copied wrong assembly')
        builds[role] = dict(binary_sha256=case.sha(folder / 'bin' / (name + '.dll')),
                            program_sha256=case.sha(project / 'Program.cs'), build_log_sha256=case.sha(folder / 'build.log'))
    for role in ('index', 'linear', 'observer'):
        folder = work / role; folder.mkdir(); checkout = folder / 'checkout'
        stock_case.build_checkout(ROOT, checkout, commit)
        policy = checkout / case.POLICY
        if role != 'index':
            policy.write_text((case.linear_source if role == 'linear' else case.observer_source)(policy.read_text()))
        changed = subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines()
        require(changed == ([] if role == 'index' else [case.POLICY]), 'forwarding-index overlay changed unrelated sources')
        cargo_env = os.environ | stock_case.BUILD_ENV | dict(CARGO_TARGET_DIR=str(target))
        with (folder / 'clean.log').open('w') as log:
            subprocess.run(['cargo', '+1.99.1', 'clean', *[a for p in stock_meta['cleaned_packages'] for a in ('-p', p)]],
                           cwd=checkout, env=cargo_env, stdout=log, stderr=subprocess.STDOUT, check=True)
        with (folder / 'build.log').open('w') as log, (folder / 'artifacts.jsonl').open('w') as out:
            subprocess.run(['cargo', '+1.99.1', *stock_case.CARGO_ARGS], cwd=checkout, env=cargo_env,
                           stdout=out, stderr=log, check=True)
        artifacts = stock_case.project_artifacts([json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()], checkout)
        shutil.copy2(target / 'debug/tdnsd', folder / 'tdnsd')
        builds[role] = dict(binary_sha256=case.sha(folder / 'tdnsd'), policy_sha256=case.sha(policy),
                            project_artifacts=artifacts, build_log_sha256=case.sha(folder / 'build.log'),
                            artifact_sha256=case.sha(folder / 'artifacts.jsonl'), clean_log_sha256=case.sha(folder / 'clean.log'))
        if role != 'observer':
            probe = checkout / 'crates/tdns-policy/examples/forwarding_compare.rs'; probe.write_bytes((ROOT / case.PROBE).read_bytes())
            with (folder / 'probe-build.log').open('w') as log, (folder / 'probe-artifacts.jsonl').open('w') as out:
                subprocess.run(['cargo', '+1.99.1', 'build', '-p', 'tdns-policy', '--example', 'forwarding_compare',
                                '--locked', '--offline', '--message-format=json'], cwd=checkout, env=cargo_env,
                               stdout=out, stderr=log, check=True)
            shutil.copy2(target / 'debug/examples/forwarding_compare', folder / 'selector')
            builds[role].update(selector_sha256=case.sha(folder / 'selector'), probe_build_log_sha256=case.sha(folder / 'probe-build.log'),
                                probe_artifact_sha256=case.sha(folder / 'probe-artifacts.jsonl'))
    require(builds['index']['binary_sha256'] == stock_meta['binary_sha256'], 'index control differs from frozen stock daemon')
    require(len({builds[role]['binary_sha256'] for role in ('index', 'linear', 'observer')}) == 3, 'forwarding-index variants are identical')
    record = dict(schema=1, source_commit=commit, source_sha256=sources, runtime_source=runtime, parent=ref, reference_pins=pins,
                  stock=stock_meta, builds=builds, scanner=case.scanner_identity((ROOT / case.POLICY).read_text()),
                  prior_commit=subprocess.check_output(['git', 'rev-parse', case.PRIOR], cwd=ROOT, text=True).strip(),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  cargo_args=stock_case.CARGO_ARGS, environment=stock_case.BUILD_ENV, approval='pending independent review')
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')


def isolate():
    outer = os.environ['TDNS_FORWARD_INDEX_PARENT_NETNS']
    require(os.readlink('/proc/self/ns/net') != outer and
            [row['ifname'] for row in json.loads(subprocess.check_output(['ip', '-j', 'link']))] == ['lo'] and
            all(json.loads(subprocess.check_output(['ip', '-j', family, 'route'])) == [] for family in ('-4', '-6')),
            'forwarding-index worker is not loopback isolated')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    print(json.dumps(dict(execution=dict(pid=os.getpid(), netns=os.readlink('/proc/self/ns/net'), parent_netns=outer))), flush=True)


def worker(work, role, suite, repeat):
    isolate(); paths = json.loads((work / 'paths.json').read_bytes())
    record = json.loads((work / 'build-record.json').read_bytes()); build = record['builds'][role]
    if role in ('legacy', 'original', 'reflection'):
        name = 'Forwarding' if role == 'reflection' else 'NativeRoutes'
        binary = work / role / 'bin' / (name + '.dll')
        require(case.sha(binary) == build['binary_sha256'], 'original forwarding-index executable changed')
        if role == 'reflection':
            source_input = ROOT / (case.INPUT if suite == 'index-current' else suite + '-inputs.json')
            command = [paths['dotnet'], str(binary), os.environ['TDNS_FORWARD_INDEX_PARENT_NETNS'],
                       str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                       record['reference_pins']['AdvancedForwardingApp'], record['reference_pins']['DnsServerCore.ApplicationCommon'],
                       str(source_input)]
        else:
            config = work / f'{role}-{suite}-{repeat}.config'; config.mkdir()
            command = [paths['dotnet'], str(binary), str(config), os.environ['TDNS_FORWARD_INDEX_PARENT_NETNS'],
                       str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                       str(ROOT / 'evidence/s04/forwarding-reference.json')]
            if suite == 'index-current': command.append(str(ROOT / case.INPUT))
        os.execve(paths['dotnet'], command, environment(work))
    if suite == 'selector':
        binary = work / role / 'selector'; require(case.sha(binary) == build['selector_sha256'], 'selector executable changed')
        wrapper = [item for fixture in case.FIXTURES for item in case.selector_wrapper(
            json.loads((ROOT / (fixture + '-inputs.json')).read_bytes()), fixture)]
        wrapper += case.selector_wrapper(case.inputs())
        path = work / f'{role}-selector-{repeat}.json'; path.write_text(json.dumps(wrapper) + '\n')
        os.execv(binary, [str(binary), str(path)])
    from replay_forwarding_index import worker as replay
    folder = work / f'{role}-daemon-{repeat}'; folder.mkdir()
    binary = work / role / 'tdnsd'; require(case.sha(binary) == build['binary_sha256'], 'forwarding-index daemon changed')
    replay(binary, folder)


def capture(work, profiles, workers):
    record = json.loads((work / 'build-record.json').read_bytes())
    require(source(record['source_commit'], record['parent'], current=True) == record['source_sha256'], 'forwarding-index producer changed')
    validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'])
    def run(profile):
        role, suite, repeat = profile
        log = work / (role + '-' + Path(suite).name + '-' + repeat + '.log')
        require(not log.exists(), 'do not overwrite a forwarding-index trial')
        run_trial(['env', 'TDNS_FORWARD_INDEX_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'), 'unshare', '-Urn',
                   sys.executable, '-B', str(ROOT / SELF), '--worker', str(work), role, suite, repeat],
                  cwd=ROOT, log=log, timeout=260)
        return log.name
    return collect_profiles(profiles, run, workers)


def original_profiles():
    return [(role, suite, repeat) for role, suite in [('reflection', fixture) for fixture in (*case.FIXTURES, 'index-current')]
            for repeat in ('a', 'b')]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path); parser.add_argument('--reference-root', type=Path)
    parser.add_argument('--app', type=Path); parser.add_argument('--stock', type=Path); parser.add_argument('--target', type=Path)
    parser.add_argument('--worker', nargs=4); parser.add_argument('--collect-original', type=Path)
    parser.add_argument('--collect-daemons', type=Path); parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args()
    if args.worker:
        worker(Path(args.worker[0]), *args.worker[1:])
    elif args.prepare:
        require(all(p is not None for p in (args.reference_root, args.app, args.stock, args.target)), 'supply reference and build inputs')
        prepare(args.prepare.resolve(), args.reference_root.resolve(), args.app.resolve(), args.stock.resolve(), args.target.resolve())
        print('Forwarding-index builds prepared and source-bound.')
    elif args.collect_original:
        work = args.collect_original.resolve()
        print(capture(work, [('legacy', 'common', 'a'), ('original', 'common', 'b')], args.workers))
        print(capture(work, original_profiles(), args.workers))
        print(capture(work, [('original', 'index-current', repeat) for repeat in ('a', 'b')], args.workers))
    elif args.collect_daemons:
        from compare_forwarding_index import originals
        originals(args.collect_daemons.resolve())
        print(capture(args.collect_daemons.resolve(), [(role, suite, repeat) for role in ('index', 'linear', 'observer')
              for suite in (('selector', 'daemon') if role != 'observer' else ('daemon',)) for repeat in ('a', 'b')], args.workers))
    else:
        parser.error('select preparation, original collection or candidate collection')
