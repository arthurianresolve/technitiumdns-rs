"""Capture the sequential plain-retry schedule for DO=0 and DO=1 clients."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from compare_resolver_timeout_fallback import normalize as normalize_original
from compare_resolver_timeout import peer_query as original_peer_query
from observe_s05_cache import POOL, PROBE, overlay, sha
from policy_report_wire import record_sections, report_text
import replay_native_timeout_fallback as native
from replay_resolver_service import ROOT, require
from runtime_source import capture_runtime_source


COLLECTOR = 'tools/reference/capture_plain_retry.py'
SOURCES = (COLLECTOR, 'tools/reference/replay_native_timeout_fallback.py',
           'tools/reference/compare_resolver_timeout_fallback.py',
           'tools/reference/compare_resolver_timeout.py', 'tools/reference/compare_resolver_stale.py',
           'tools/reference/compare_resolver_positive_ede.py', 'tools/reference/compare_policy_lists.py',
           'tools/reference/policy_report_wire.py', 'tools/reference/observe_s05_cache.py', str(PROBE),
           'evidence/s05/resolver-timeout-fallback-inputs.json',
           'evidence/s05/resolver-timeout-fallback-reference.json')
base_query = native.client_query


def runner_source(source):
    # Keep the shared runner and its frozen DO=0 callers unchanged. Only the
    # disposable copy accepts a new input that changes client DO on this schedule.
    old = '            var lookup = QueryAsync(Request(nextId++));'
    require(source.count(old) == 1, 'plain-retry runner first-query anchor differs')
    source = source.replace(old, '''            bool clientDo = spec.TryGetProperty("client_dnssec_ok", out var doProperty)
                && doProperty.GetBoolean();
            var lookup = QueryAsync(Request(nextId++, clientDo));''')
    old = '            var fallbackNext = await QueryAsync(Request(nextId++));'
    require(source.count(old) == 1, 'plain-retry runner warm-query anchor differs')
    return source.replace(old, '            var fallbackNext = await QueryAsync(Request(nextId++, clientDo));')


def query(spec, index, dnssec_ok):
    wire = bytearray(base_query(spec, index))
    if dnssec_ok:
        wire[-4:-2] = b'\x80\x00'
    return bytes(wire)


def reply(wire, spec, ident):
    wire_id, flags, questions = struct.unpack_from('!HHH', wire)
    answers, authorities, extra = record_sections(wire)
    expected_question = native.wire_name(spec['name']) + b'\0\1\0\1'
    require(wire_id == ident and questions == 1 and flags == 0x8180 and
            wire[12:12 + len(expected_question)] == expected_question and
            not authorities and len(answers) == 1 and answers[0].kind == 1 and
            answers[0].owner == spec['name'] and answers[0].dns_class == 1 and
            answers[0].data == bytes([192, 0, 2, 29]) and 59 <= answers[0].ttl <= 60 and
            len(extra) == 1 and extra[0].kind == 41 and extra[0].dns_class == 1232,
            'plain-retry client ID, answer or EDNS differs')
    _, ede = report_text((), [(r.kind, r.ttl, r.data) for r in extra])
    require(not ede and not extra[0].data and extra[0].ttl in (0, 0x8000),
            'plain-retry client diagnostics or OPT differs')
    return dict(id=ident, rcode=0, ad=False, address='192.0.2.29', ttl=answers[0].ttl,
                dnssec_ok=extra[0].ttl == 0x8000, signatures=[], ede=[])


def source_record():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = list(SOURCES) + subprocess.check_output(
        ['git', 'ls-files', 'tools/reference/ResolverReply'], cwd=ROOT, text=True).splitlines()
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit the plain-retry collector before measurement')
    return dict(schema=1, case='S05-FAILURE-001', source_commit=commit,
                source_sha256={path: sha(ROOT / path) for path in paths})


def original(args):
    args.output.mkdir(parents=True)
    record = source_record()
    spec, baseline = native.fixture()
    source = args.output / 'source'
    shutil.copytree(ROOT / 'tools/reference/ResolverReply', source,
                    ignore=shutil.ignore_patterns('obj', 'bin'))
    path = source / 'ResolverTimeout.cs'
    path.write_text(runner_source(path.read_text()))
    record['runner_overlay_sha256'] = sha(path)
    environment = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent),
                       DOTNET_CLI_HOME=str(args.output / 'cli'), DOTNET_NOLOGO='1',
                       DOTNET_CLI_TELEMETRY_OPTOUT='1')
    command = [str(args.dotnet), 'build', str(source / 'ResolverReply.csproj'), '-c', 'Release',
               '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
               '-p:ReferenceBin=' + str(args.reference_bin), '-o', str(args.output / 'bin')]
    with (args.output / 'build.log').open('wb') as log:
        subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=180)
    record['runner_sha256'] = sha(args.output / 'bin/ResolverReply.dll')
    record['sdk'] = subprocess.check_output([str(args.dotnet), '--version'], env=environment, text=True).strip()
    record['results'] = []
    parent = os.readlink('/proc/self/ns/net')
    for dnssec_ok in (False, True):
        for repeat in ('a', 'b'):
            folder = args.output / (str(dnssec_ok).lower() + '-' + repeat)
            folder.mkdir()
            config = folder / 'config'
            config.mkdir()
            inputs = folder / 'inputs.json'
            inputs.write_text(json.dumps(dict(spec, client_dnssec_ok=dnssec_ok)))
            command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                       'ip link set lo up\nexec "$@"', 'original-plain-retry', str(args.dotnet),
                       str(args.output / 'bin/ResolverReply.dll'), parent,
                       str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                       str(ROOT / 'evidence/s04/core-wire-reference.json'), str(inputs), str(config),
                       '--timeout-fallback']
            with (folder / 'raw.jsonl').open('wb') as output, (folder / 'stderr').open('wb') as error:
                subprocess.run(command, cwd=ROOT, env=environment, stdout=output, stderr=error,
                               check=True, timeout=20)
            raw = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
            header, observed = raw
            require(not (folder / 'stderr').read_bytes() and
                    header['assemblies'] == baseline['provenance']['assemblies'],
                    'original plain-retry loaded assemblies or error differs')
            if not dnssec_ok:
                require(normalize_original((header, [observed]), spec)[1] == baseline['trial'],
                        'plain-retry overlay changed the frozen DO=0 baseline')
            replies = []
            for index, phase in enumerate(('first', 'next')):
                exchange = observed[phase]
                require(bytes.fromhex(exchange['query_hex']) == query(spec, index, dnssec_ok),
                        'original plain-retry client query differs')
                replies.append(reply(bytes.fromhex(exchange['response_hex']), spec, spec['first_id'] + index))
            require(observed['warm_peer'] == [], 'original plain-retry warm peer work differs')
            require(len(observed['first_peer']) == 2 and
                    original_peer_query(observed['first_peer'][0], spec, True) ==
                    original_peer_query(observed['first_peer'][1], spec, False),
                    'original plain-retry peer flags or transaction correlation differ')
            record['results'].append(dict(client_dnssec_ok=dnssec_ok, repeat=repeat, process=header['process'],
                loaded_assemblies={row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']},
                replies=replies, cold_peer_queries=len(observed['first_peer']), warm_peer_queries=0,
                peer=[dict(edns=index == 0, dnssec_ok=False) for index in range(len(observed['first_peer']))],
                published=observed['published'], raw_sha256=sha(folder / 'raw.jsonl')))
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'report.json')


def candidate(args):
    parent = os.readlink('/proc/self/ns/net')
    args.output.mkdir(parents=True)
    record = source_record()
    record.update(runtime_source=capture_runtime_source(ROOT, record['source_commit']),
                  daemon_sha256=sha(args.daemon), variant=args.variant, results=[])
    if args.variant == 'observer':
        expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
        require((args.observer_source / POOL).read_bytes() == expected, 'plain-retry observer overlay differs')
        record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for dnssec_ok in (False, True):
        for repeat in ('a', 'b'):
            folder = args.output / (str(dnssec_ok).lower() + '-' + repeat)
            folder.mkdir()
            command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                       str(Path(__file__)), 'trial', '--daemon', str(args.daemon), '--output', str(folder),
                       '--dnssec-ok', str(int(dnssec_ok)), '--parent-netns', parent]
            with (folder / 'worker.log').open('wb') as log:
                subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=15)
            result = json.loads((folder / 'report.json').read_bytes())
            record['results'].append(dict(result, client_dnssec_ok=dnssec_ok, repeat=repeat))
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'report.json')


def trial(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns, 'plain-retry trial namespace reused')
    os.environ['TDNS_TIMEOUT_FALLBACK_PARENT_NETNS'] = args.parent_netns
    native.require_namespace()
    snapshots = args.output / 'snapshots.jsonl'
    os.environ['TDNS_SYNTHETIC_CACHE_OBSERVATIONS'] = str(snapshots)
    spec, baseline = native.fixture()
    native.client_query = lambda spec, index: query(spec, index, bool(args.dnssec_ok))
    native.typed_client = reply
    rows, pid = native.capture(args.daemon, args.output, spec, baseline)
    result = dict(process=pid, rows=rows,
                  snapshots=[json.loads(line) for line in snapshots.read_text().splitlines()]
                  if snapshots.exists() else [])
    (args.output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='operation', required=True)
    for name in ('original', 'candidate', 'trial'):
        sub = subparsers.add_parser(name)
        sub.add_argument('--output', type=Path, required=True)
        if name == 'original':
            sub.add_argument('--dotnet', type=Path, required=True)
            sub.add_argument('--reference-bin', type=Path, required=True)
        else:
            sub.add_argument('--daemon', type=Path, required=True)
        if name == 'candidate':
            sub.add_argument('--variant', choices=('stock', 'observer'), required=True)
            sub.add_argument('--observer-source', type=Path)
        if name == 'trial':
            sub.add_argument('--parent-netns', required=True)
            sub.add_argument('--dnssec-ok', type=int, choices=(0, 1), required=True)
    args = parser.parse_args()
    dict(original=original, candidate=candidate, trial=trial)[args.operation](args)
