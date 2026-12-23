"""Capture actual pending WhenAny callers on unchanged pinned server assemblies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from capture_process import run_trial
from compare_policy_lists import read_capture, require
import compare_resolver_waiter_cap as parent

ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/original-waiter-lifecycle/inputs.json'
PROBE = 'tools/reference/original_waiter_observer.cs'
SELF = 'tools/reference/original_waiter_lifecycle.py'
BASE = 'tools/reference/ResolverWaiterCap/Program.cs'
PROJECT = 'tools/reference/ResolverWaiterCap/ResolverWaiterCap.csproj'
SOURCES = (INPUT, PROBE, SELF, BASE, PROJECT, 'tools/reference/verify_original_waiter_lifecycle.py',
           'tools/reference/compare_resolver_waiter_cap.py', 'tools/reference/compare_policy_lists.py',
           'tools/reference/policy_report_wire.py', 'tools/reference/capture_process.py',
           'evidence/s00/review-2026-12-15/reproduction.json', 'evidence/s04/core-wire-reference.json')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec():
    data = json.loads((ROOT / INPUT).read_bytes())
    for item in data['parents'].values():
        require(sha(ROOT / item['path']) == item['sha256'], 'original waiter independent parent changed')
    return data


def profiles():
    data = spec()
    return [('legacy', 3, r) for r in data['repeats']] + [('observer', n, r) for n in data['counts'] for r in data['repeats']]


def source(commit, current=True):
    paths = (*SOURCES, *(v['path'] for v in spec()['parents'].values()))
    hashes = {p: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{p}'], cwd=ROOT)).hexdigest() for p in paths}
    require(not current or all(sha(ROOT / p) == value for p, value in hashes.items()), 'original waiter producer is dirty')
    return hashes


def runner_source(text):
    data = spec()
    edits = (
        ('spec.GetProperty("same_key_callers").GetInt32() != 3',
         f'spec.GetProperty("same_key_callers").GetInt32() is < 1 or > {max(data["counts"])}'),
        ('using var manifest =', 'var waiterCalibration = await WaiterInspector.CalibrateAsync();\nusing var manifest ='),
        ('using var first = Client();\nusing var second = Client();\nusing var third = Client();\nUdpClient[] clients = [first, second, third];',
         'using var clientOwner = new WaiterClients(spec.GetProperty("same_key_callers").GetInt32(), Client);\nvar clients = clientOwner.Clients;'),
        ('    await clients[index].SendAsync(wire, timeout.Token);',
         f'    await clients[index].SendAsync(wire, timeout.Token);\n    if ((index + 1) % {data["batch"]} == 0) await Task.Delay({data["batch_gap_ms"]}, timeout.Token);'),
        ('var held = new {', 'var waiterObservation = WaiterInspector.Read(PendingTask());\nvar held = new {\n    observed_waiters = waiterObservation,'),
        ('    peer_observer_control = true,', '    waiter_calibration = waiterCalibration,\n    runner_sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(typeof(WaiterInspector).Assembly.Location))),\n    corelib = new { identity = typeof(Task).Assembly.FullName, sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(typeof(Task).Assembly.Location))) },\n    peer_observer_control = true,'),
    )
    for before, after in edits:
        require(text.count(before) == 1, 'original waiter runner anchor changed')
        text = text.replace(before, after)
    return text + '''
Task PendingTask()
{
    const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
    var tasks = typeof(DnsServer).GetField("_resolverTasks", flags)!.GetValue(server)!;
    var values = (System.Collections.IEnumerable)tasks.GetType().GetProperty("Values")!.GetValue(tasks)!;
    var all = values.Cast<Task>().ToArray();
    if (all.Length != 1 || all[0].IsCompleted) throw new InvalidDataException("Expected exactly one pending original task");
    return all[0];
}
'''


def prepare(work, reference, legacy):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    hashes = source(commit)
    frozen = json.loads((ROOT / spec()['parents']['reference']['path']).read_bytes())
    parent.validate_reference(frozen)
    require(sha(legacy) == frozen['provenance']['runner_dll_sha256'], 'legacy original runner changed')
    project = work / 'project'; project.mkdir()
    (project / 'Program.cs').write_text(runner_source((ROOT / BASE).read_text()))
    (project / 'WaiterInspector.cs').write_bytes((ROOT / PROBE).read_bytes())
    (project / 'OriginalWaiterLifecycle.csproj').write_bytes((ROOT / PROJECT).read_bytes())
    command = ['dotnet', 'build', str(project / 'OriginalWaiterLifecycle.csproj'), '-c', 'Release',
               '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
               '-p:IncludeSourceRevisionInInformationalVersion=false', '-p:ReferenceBin=' + str(reference), '-o', str(work / 'bin')]
    with (work / 'build.log').open('w') as stream:
        subprocess.run(command, env=environment(), stdout=stream, stderr=subprocess.STDOUT, check=True)
    require(not (work / 'bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded reference dependency copied')
    build = dict(source_commit=commit, source_sha256=hashes, runner_source_sha256=sha(project / 'Program.cs'),
                 runner_dll_sha256=sha(work / 'bin/OriginalWaiterLifecycle.dll'),
                 legacy_dll_sha256=sha(legacy), build_log_sha256=sha(work / 'build.log'),
                 dotnet_sdk=subprocess.check_output(['dotnet', '--version'], env=environment(), text=True).strip(),
                 reference_pins=frozen['provenance'] | {})
    (work / 'build-record.json').write_text(json.dumps(build, indent=2) + '\n')
    (work / 'legacy.path').write_text(str(legacy) + '\n')


def environment():
    # Use the established private development toolchain; never change host defaults.
    dotnet = Path(os.environ['TDNS_REFERENCE_DOTNET']).resolve()
    return os.environ | dict(PATH=str(dotnet.parent) + os.pathsep + os.environ['PATH'], DOTNET_ROOT=str(dotnet.parent),
                             DOTNET_CLI_HOME=str(dotnet.parent.parent / 'cli'),
                             NUGET_PACKAGES=str(dotnet.parent.parent / 'packages'),
                             DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')


def worker(work, role, count, repeat):
    check_binaries(work, json.loads((work / 'build-record.json').read_bytes()))
    links = json.loads(subprocess.check_output(['ip', '-j', 'link'], text=True))
    require([r['ifname'] for r in links] == ['lo'] and os.readlink('/proc/self/ns/net') != os.environ['TDNS_WAITER_PARENT_NETNS'],
            'original waiter capture not isolated')
    for family in ('-4', '-6'):
        require(not json.loads(subprocess.check_output(['ip', '-j', family, 'route'], text=True)), 'original waiter external route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    base = json.loads((ROOT / spec()['parents']['inputs']['path']).read_bytes()) | dict(same_key_callers=count)
    trial = work / f'{role}-{count}-{repeat}'; trial.mkdir()
    inputs = trial / 'inputs.json'; inputs.write_text(json.dumps(base))
    (trial / 'config').mkdir()
    runner = Path((work / 'legacy.path').read_text().strip()) if role == 'legacy' else work / 'bin/OriginalWaiterLifecycle.dll'
    command = ['taskset', '-c', str(min(os.sched_getaffinity(0))), os.environ['TDNS_REFERENCE_DOTNET'], str(runner),
               os.environ['TDNS_WAITER_PARENT_NETNS'], str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
               str(ROOT / 'evidence/s04/core-wire-reference.json'), str(inputs), str(trial / 'config')]
    os.execvpe(command[0], command, environment())


def check_binaries(work, build):
    legacy = Path((work / 'legacy.path').read_text().strip())
    require(sha(legacy) == build['legacy_dll_sha256'] and
            sha(work / 'bin/OriginalWaiterLifecycle.dll') == build['runner_dll_sha256'],
            'original waiter executable changed')


def collect(work):
    from verify_original_waiter_lifecycle import normalize, validate
    build = json.loads((work / 'build-record.json').read_bytes())
    require(source(build['source_commit']) == build['source_sha256'], 'original waiter producer changed')
    check_binaries(work, build)
    rows = []
    previous = os.environ.get('TDNS_WAITER_PARENT_NETNS')
    os.environ['TDNS_WAITER_PARENT_NETNS'] = os.readlink('/proc/self/ns/net')
    try:
        for role, count, repeat in profiles():
            log = work / f'{role}-{count}-{repeat}.jsonl'
            require(not log.exists(), 'do not overwrite a retained original waiter trial')
            run_trial(['unshare', '-Urn', sys.executable, '-B', str(ROOT / SELF), '--worker', str(work), role, str(count), repeat],
                      cwd=ROOT, log=log, timeout=25)
            check_binaries(work, build)
            header, raw = read_capture(log)
            observation = normalize(header, raw, role, count)
            rows.append(dict(role=role, callers=count, repeat=repeat, process=header['process'], raw_sha256=sha(log),
                             header={k: v for k, v in header.items() if k not in ('netns', 'parent_netns')},
                             isolated_loopback=header['netns'] != header['parent_netns'], observation=observation))
    finally:
        if previous is None: os.environ.pop('TDNS_WAITER_PARENT_NETNS', None)
        else: os.environ['TDNS_WAITER_PARENT_NETNS'] = previous
    result = dict(schema=1, case=spec()['case'], schedule=spec()['schedule'], build=build, results=rows)
    validate(result)
    (work / 'report.json').write_text(json.dumps(result, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--legacy', type=Path)
    parser.add_argument('--collect', type=Path)
    parser.add_argument('--worker', nargs=4)
    args = parser.parse_args()
    if args.worker:
        folder, role, number, repeat = args.worker
        worker(Path(folder), role, int(number), repeat)
    elif args.prepare:
        require(args.reference is not None and args.legacy is not None, 'supply reference assemblies and frozen legacy runner')
        args.prepare.mkdir(parents=True, exist_ok=True)
        prepare(args.prepare.resolve(), args.reference.resolve(), args.legacy.resolve())
    else:
        require(args.collect is not None, 'select preparation or capture')
        collect(args.collect.resolve())
