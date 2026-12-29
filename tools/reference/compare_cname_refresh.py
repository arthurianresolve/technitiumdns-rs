#!/usr/bin/env python3
"""Compare S04-IMPACT-002 policy rotations against a live, pinned Technitium cache."""

import argparse
import copy
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time

import dns.message

from compare_policy_lists import require
import replay_cname_policy_refresh as candidate
from replay_resolver_service import channel, quiet


ROOT = candidate.ROOT
REPORT = candidate.FOLDER / 'cname-refresh-original.json'
MANIFEST = ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'
PROBE = Path(__file__).with_name('CnameRefresh')
SOURCES = (Path(__file__), PROBE / 'Program.cs', PROBE / 'CnameRefresh.csproj',
           Path(candidate.__file__), candidate.INPUTS, candidate.REFERENCE, MANIFEST)


def sources():
    return {str(path.relative_to(ROOT)): candidate.digest(path.read_bytes()) for path in SOURCES}


def exchange(client, peer, packet, unfiltered, sequence, start):
    """Offer the same complete chain, then suffixes only on explicit peer requests."""
    ident = 18000 + sequence
    client.send(ident.to_bytes(2, 'big') + bytes.fromhex(packet['query_hex'])[2:])
    questions = []
    deadline = time.monotonic() + 4
    while True:
        ready = select.select([client, peer], [], [], max(0, deadline - time.monotonic()))[0]
        require(ready and time.monotonic() <= deadline, 'missing original client response')
        if peer not in ready:
            break
        wire, remote = peer.recvfrom(4096)
        query = dns.message.from_wire(wire)
        require(remote[0] == '127.0.0.1' and len(query.question) == 1
                and query.question[0].rdtype == 1 and query.question[0].rdclass == 1,
                'unexpected original upstream question or source')
        name = query.question[0].name
        questions.append(name.to_text().lower())
        reply = copy.deepcopy(unfiltered)
        reply.id, reply.question = query.id, query.question
        index = [record.name for record in reply.answer].index(name)
        reply.answer = reply.answer[index:]
        peer.sendto(reply.to_wire(), remote)
    message = dns.message.from_wire(client.recv(4096))
    elapsed = int((time.monotonic() - start) * 1000)
    require(message.id == ident, 'uncorrelated original reply')
    quiet(peer, 0.05)
    return {'id': ident, 'peer_questions': questions, 'elapsed_ms': elapsed,
            'answer_ttls': [rrset.ttl for rrset in message.answer],
            'response_identity': candidate.response_identity(message)}


def read_line(process):
    require(select.select([process.stdout], [], [], 8)[0], 'reference publication timed out')
    line = process.stdout.readline()
    require(line, 'reference stopped during publication')
    return line.strip()


def observe(command, schedule, packets, folder):
    folder.mkdir()
    with channel() as peer, channel() as client, subprocess.Popen(
            [*command, MANIFEST, candidate.INPUTS, folder, str(peer.getsockname()[1])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            meta = json.loads(read_line(process))
            require(meta['pid'] == process.pid, 'wrong reference process')
            client.connect(('127.0.0.1', 54055))
            upstream = dns.message.from_wire(bytes.fromhex(packets['no-block']['response_hex']))
            phases = []
            for i, state in enumerate(schedule):
                print(state, file=process.stdin, flush=True)
                fingerprint = read_line(process)
                if i == 0:
                    start = time.monotonic()
                reads = [exchange(client, peer, packets[state], upstream, 2 * i + j, start)
                         for j in range(2)]
                phases.append({'state': state, 'feed_sha256': fingerprint, 'reads': reads})
                if i < len(schedule) - 1:
                    time.sleep(max(0, start + i + 1 - time.monotonic()))
            process.stdin.close()
            require(process.wait(timeout=8) == 0 and not process.stdout.read(), 'reference shutdown failed')
            quiet(peer, 0.05)
            return {'process': meta, 'phases': phases}
        finally:
            if process.poll() is None:
                process.kill()


def build(reference, work):
    manifest = json.loads(MANIFEST.read_bytes())
    for project, source in manifest['source'].items():
        if isinstance(source, dict):
            revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=reference / project, text=True)
            require(revision.strip() == source['commit'], f'wrong reference source for {project}')
    dotnet = reference / 'dotnet/dotnet'
    os.environ.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(work / 'cli'),
                      DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1',
                      DOTNET_GENERATE_ASPNET_CERTIFICATE='false', DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true')
    sdk = subprocess.check_output([dotnet, '--version'], text=True).strip()
    require(sdk == '10.0.405', 'wrong .NET SDK')
    binary = work / 'bin/CnameRefresh.dll'
    release = reference / 'DnsServer/DnsServerCore/bin/Release'
    subprocess.run([dotnet, 'build', PROBE / 'CnameRefresh.csproj', '-c', 'Release', '--disable-build-servers',
                    '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
                    f'-p:PathMap={ROOT}=/_/project', f'-p:ReferenceBin={release}', '-o', binary.parent],
                   check=True)
    require(not (binary.parent / 'Microsoft.Bcl.Cryptography.dll').exists(), 'unexpected advisory dependency')
    for name, sha in manifest['build_sha256'].items():
        if name != 'Runner':
            require(candidate.digest((binary.parent / f'{name}.dll').read_bytes()) == sha,
                    f'changed reference assembly {name}')
    return dotnet, binary, sdk


def capture(reference, outer_netns):
    require(os.readlink('/proc/self/ns/net') != outer_netns, 'network isolation failed')
    require(socket.if_nameindex() == [(1, 'lo')], 'use a disposable network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    _, packets = candidate.fixture()
    with tempfile.TemporaryDirectory(dir=ROOT / '.reference') as temporary:
        work = Path(temporary)
        dotnet, binary, sdk = build(reference, work)
        command = [dotnet, binary, outer_netns]
        wrong = json.loads(MANIFEST.read_bytes())
        wrong['build_sha256']['DnsServerCore'] = '0' * 64
        bad = work / 'wrong.json'
        bad.write_text(json.dumps(wrong))
        control = subprocess.run([*command, bad, candidate.INPUTS, work, '1'], capture_output=True,
                                 input=b'', timeout=8)
        require(control.returncode == 1 and b'Reference assembly digest mismatch: DnsServerCore' in control.stderr,
                'probe failed to reject substituted assembly identity')
        return {'schema': 1, 'case': 'S04-IMPACT-002', 'source_sha256': sources(), 'sdk': sdk,
                'probe_sha256': candidate.digest(binary.read_bytes()), 'assembly_control_rejected': True,
                'dnspython': dns.__version__, 'runs': [
                    observe(command, schedule, packets, work / str(i))
                    for i, schedule in enumerate(candidate.SCHEDULES * 2)
                ]}


def compare(original, rust):
    require(original['schema'] == 1 and original['case'] == 'S04-IMPACT-002'
            and original['source_sha256'] == sources() and original['sdk'] == '10.0.405'
            and len(bytes.fromhex(original['probe_sha256'])) == 32 and original['assembly_control_rejected'] is True
            and original['dnspython'] == '2.9.2' == dns.__version__, 'original provenance changed')
    spec, packets = candidate.fixture()
    provenance = json.loads(candidate.REFERENCE.read_bytes())['provenance']
    pids = set()
    for server, daemon, schedule in zip(original['runs'], rust['runs'], candidate.SCHEDULES * 2, strict=True):
        process = server['process']
        pid = process['pid']
        require(type(pid) is int and pid > 0 and pid not in pids, 'reference process reused')
        pids.add(pid)
        require(all(process[key] == provenance[key] for key in ('runtime', 'culture', 'assemblies')),
                'reference assembly or runtime changed')
        previous = 0
        for i, (phase, other, state) in enumerate(zip(server['phases'], daemon['phases'], schedule, strict=True)):
            require(phase['state'] == state and phase['feed_sha256'] == other['feed_sha256']
                    and phase['feed_sha256'] == candidate.digest(candidate.feed_body(spec, state)),
                    'original feed publication differs')
            expected = dns.message.from_wire(bytes.fromhex(packets[state]['response_hex']))
            identity = candidate.response_identity(expected)
            for j, (read, target) in enumerate(zip(phase['reads'], other['reads'], strict=True)):
                age = read['elapsed_ms']
                require(read['id'] == target['id'] and read['response_identity'] == identity
                        and read['response_identity'] == target['response_identity'], 'client reply differs')
                require(type(age) is int and previous <= age < 20_000 and age >= i * 1000
                        and len(read['answer_ttls']) == len(expected.answer)
                        and all(type(ttl) is int and spec['ttl'] - age // 1000 - 1 <= ttl
                                <= spec['ttl'] - max(0, age // 1000 - 1)
                                for ttl in read['answer_ttls']), 'original answer age differs')
                previous = age
                calls = [name + '.' for name in spec['chain']] if i == j == 0 else []
                require(read['peer_questions'] == calls, 'original peer work differs')
    return {'processes_per_resolver': len(pids), 'replies_matched': 8 * len(pids),
            'original_peer_questions': 3 * len(pids), 'candidate_peer_questions': len(pids)}


def verify_controls(original, rust):
    """Keep replay sensitive to differences even if all expected client replies are retained."""
    altered = copy.deepcopy(original)
    first, second = altered['runs'][:2]
    cold, warm = first['phases'][0]['reads']
    changed = first['phases'][1]
    for row, key, wrong, reason in (
        (second['process'], 'pid', first['process']['pid'], 'reference process reused'),
        (first['process'], 'assemblies', [], 'reference assembly or runtime changed'),
        (changed, 'feed_sha256', first['phases'][0]['feed_sha256'], 'original feed publication differs'),
        (changed['reads'][0], 'response_identity', cold['response_identity'], 'client reply differs'),
        (cold, 'answer_ttls', [0] * len(cold['answer_ttls']), 'original answer age differs'),
        (cold, 'peer_questions', cold['peer_questions'][:-1], 'original peer work differs'),
        (warm, 'peer_questions', cold['peer_questions'], 'original peer work differs'),
    ):
        saved = row[key]
        row[key] = wrong
        try:
            compare(altered, rust)
        except ValueError as error:
            require(str(error) == reason, f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'accepted invalid original observation: {reason}')
        row[key] = saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, help='directory containing the pinned dotnet, DnsServer and TechnitiumLibrary')
    parser.add_argument('--report', type=Path, default=REPORT)
    parser.add_argument('--outer-netns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.capture and args.outer_netns is None:
        os.execvp('unshare', ['unshare', '-Urn', sys.executable, '-B', __file__, *sys.argv[1:],
                             '--outer-netns', os.readlink('/proc/self/ns/net')])
    rust = json.loads(candidate.REPORT.read_bytes())
    candidate.verify(rust)
    if args.capture:
        (ROOT / '.reference').mkdir(exist_ok=True)
        original = capture(args.capture.resolve(strict=True), args.outer_netns)
    else:
        original = json.loads(args.report.read_bytes())
    summary = compare(original, rust)
    verify_controls(original, rust)
    if args.capture:
        with args.report.open('x') as output:
            json.dump(original, output, indent=2)
            output.write('\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
