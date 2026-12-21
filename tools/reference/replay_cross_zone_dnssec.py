"""Replay signed and insecure CNAME transitions against pinned PowerDNS peers."""

import argparse
import base64
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

import check_powerdns_authority as auth
from check_powerdns_recursor import REC_ADDR, REC_SHA, REC_VERSION, configure, response
from compare_policy_lists import require
from runtime_source import objects, validate_runtime_source

PROJECT = Path(__file__).resolve().parents[2]


ZONES = {'classic.test.': ('ed25519', 15), 'pq.test.': ('mldsa44', 18),
         'unsigned.test.': (None, None)}
LINKS = [('classic', 'pq'), ('pq', 'classic'), ('unsigned', 'pq'), ('pq', 'unsigned')]
OUTCOMES = [('address', 'www', 0), ('nodata', 'v6', 0), ('nxdomain', 'absent', 3)]


def setup_zones(root, files):
    def util(*args):
        return subprocess.check_output(
            [files['util'], f'--config-dir={root}', *args], cwd=root,
            text=True, timeout=8, stderr=subprocess.PIPE)

    origins = {**ZONES, 'test.': ('ed25519', 15), '.': ('ed25519', 15)}
    paths = {origin: root / f'zone{i}' for i, origin in enumerate(origins)}
    (root / 'named.conf').write_text(''.join(f'zone "{zone}" {{ type master; file "{path}"; }};\n'
                                             for zone, path in paths.items()))
    children = dict.fromkeys(origins, '')
    for zone, (algorithm, _) in origins.items():
        ns = 'ns.' + zone if zone != '.' else 'ns.'
        records = (f'{zone} 60 IN SOA {ns} hostmaster. 1 60 60 3600 60\n'
                   f'{zone} 60 IN NS {ns}\n{ns} 60 IN A {auth.PEER[0]}\n' + children[zone])
        if zone in ZONES:
            records += f'www.{zone} 60 IN A 192.0.2.18\nv6.{zone} 60 IN AAAA 2001:db8::18\n'
            records += ''.join(f'{label}-{end}.{zone} 60 IN CNAME {target}.{end}.test.\n'
                               for start, end in LINKS if zone == f'{start}.test.'
                               for label, target, _ in OUTCOMES)
        paths[zone].write_text(records)
        if algorithm is not None:
            util('zone', 'add-key', zone, 'ksk', 'active', 'published', algorithm)
        if zone == '.':
            continue
        parent = 'test.' if zone in ZONES else '.'
        children[parent] += f'{zone} 60 IN NS {ns}\n{ns} 60 IN A {auth.PEER[0]}\n'
        if algorithm is not None:
            fields = [line.partition(';')[0].split() for line in util('zone', 'export-ds', zone).splitlines()]
            ds, = [f[-4:] for f in fields if len(f) >= 5 and f[-5].upper() == 'DS' and f[-2] == '2']
            children[parent] += f'{zone} 60 IN DS {" ".join(ds)}\n'
    with sqlite3.connect(root / 'zones.sqlite3') as database:
        row, = database.execute("SELECT id FROM cryptokeys WHERE domain IN ('','.')")
    key = util('zone', 'export-dnskey', '.', str(row[0])).partition(';')[0].split()
    require(key[-4:-1] == ['257', '3', '15'], 'missing public fixture root')
    return base64.b64decode(key[-1], validate=True)


def check_reply(row, start, end, label, name, target, rcode, *, failed=False):
    source_algorithm = ZONES[f'{start}.test.'][1]
    target_algorithm = ZONES[f'{end}.test.'][1]
    require(row['rcode'] == (2 if failed else rcode)
            and row['ad'] is (not failed and None not in (source_algorithm, target_algorithm))
            and row['aa'] is False and row['tc'] is False and row['cd'] is False,
            f'{name} reply flags or RCODE differ')
    if failed:
        require(row['ede'] == [6] and not row['cnames'] and not row['addresses'],
                f'{name} did not reproduce the prior DNSSEC failure')
        return
    require(row['cnames'] == [[name[:-1], target[:-1]]], f'{name} alias differs')
    require(row['addresses'] == (['192.0.2.18'] if label == 'address' else []),
            f'{name} address differs')
    signatures = {tuple(proof) for proof in row['proofs']}
    require((name[:-1], 5, source_algorithm) in signatures if source_algorithm else
            all(covered != 5 for _, covered, _ in signatures), f'{name} alias signing differs')
    if label == 'address':
        require((target[:-1], 1, target_algorithm) in signatures if target_algorithm else
                all(covered != 1 for _, covered, _ in signatures), f'{name} target signing differs')
    elif target_algorithm:
        require((f'{end}.test', 6, target_algorithm) in signatures
                and any(covered == 47 and algorithm == target_algorithm
                        for _, covered, algorithm in signatures), f'{name} signed denial differs')


def trial(root, daemon, recursor, files, before):
    authority = root / 'auth'
    authority.mkdir()
    auth.setup_database(authority, files)
    configure(root, setup_zones(authority, files))
    rust = [daemon, '--resolver-config', 'resolver.json', '--admin-listen', '127.0.0.1:0',
            '--dns-listen', f'{auth.RESOLVER[0]}:{auth.RESOLVER[1]}']
    peer_log = root / 'peer.log'
    actors = [('recursor', REC_ADDR, '127.0.0.1'),
              ('ordinary', auth.RESOLVER, '127.0.0.31'),
              ('strict', auth.RESOLVER, '127.0.0.32')]
    rows = []
    with (auth.service([files['server'], f'--config-dir={authority}'], root, peer_log, os.environ) as peer,
          auth.service([recursor, f'--config-dir={root}'], root, root/'rec.log', os.environ) as rec,
          auth.service(rust, root, root/'daemon.log', os.environ) as resolver):
        for endpoint, process, executable in [(auth.PEER, peer, files['server']),
                                              (REC_ADDR, rec, recursor), (auth.RESOLVER, resolver, daemon)]:
            auth.wait_port(endpoint, process)
            require(Path(f'/proc/{process.pid}/exe').samefile(executable), 'unexpected running binary')
        for start, end in LINKS:
            for label, terminal, rcode in OUTCOMES:
                name = f'{label}-{end}.{start}.test.'
                target = f'{terminal}.{end}.test.'
                for actor, endpoint, source in actors:
                    failed = before and actor != 'recursor' and (
                        (start == 'classic' and actor == 'strict') or
                        (start == 'unsigned' and label != 'address'))
                    for phase in ('cold',) if actor == 'recursor' else ('cold', 'warm'):
                        previous_queries = auth.peer_queries(peer_log)
                        reply = response(auth.ask(endpoint, name, 1, 200 + len(rows), source=source))
                        check_reply(reply, start, end, label, name, target, rcode, failed=failed)
                        all_queries = auth.peer_queries(peer_log)
                        peer_source = '127.0.0.23' if actor == 'recursor' else '127.0.0.22'
                        query_delta = sorted(
                            query for query in all_queries[len(previous_queries):]
                            if query[1] == peer_source
                        )
                        rust_queries = query_delta if actor != 'recursor' else []
                        if actor != 'recursor':
                            require(reply['ede'] == ([6] if failed else []), f'{name} unexpected EDE')
                            if phase == 'warm' and not failed:
                                require(not rust_queries, f'{actor} {name} warm lookup repeated peer work: {rust_queries}')
                        rows.append(dict(name=name, actor=actor, phase=phase, reply=reply,
                                         peer_query_delta=query_delta,
                                         rust_peer_queries=rust_queries))
        pids = [peer.pid, rec.pid, resolver.pid]
        return dict(pids=pids, rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('authority-prefix', 'recursor', 'daemon', 'work-dir'):
        parser.add_argument(f'--{name}', required=True, type=lambda s: Path(s).resolve())
    parser.add_argument('--library-dir', action='append', type=lambda s: Path(s).resolve(), default=[])
    parser.add_argument('--before', action='store_true')
    parser.add_argument('--source-commit')
    parser.add_argument('--historical-source', action='store_true')
    args = parser.parse_args()
    auth.require_isolated_namespace()
    for directory in args.library_dir:
        require(directory.is_dir(), f'missing PowerDNS library directory: {directory}')
    if args.library_dir:
        os.environ['LD_LIBRARY_PATH'] = os.pathsep.join(map(str, args.library_dir))
    files = auth.package_files(args.authority_prefix)
    require({k: auth.sha256(v) for k, v in files.items()} == auth.FILES
            and auth.sha256(args.recursor) == REC_SHA, 'unexpected PowerDNS executables or backend')
    root = Path(tempfile.mkdtemp(prefix='alias-', dir=args.work_dir))
    result = trial(root, args.daemon, args.recursor, files, args.before)
    evidence = dict(case='S05-PQ-DNSSEC-002', before=args.before,
                    namespace=os.readlink('/proc/self/ns/net'),
                    outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'],
                    daemon_sha256=auth.sha256(args.daemon),
                    recursor_version=REC_VERSION, recursor_sha256=REC_SHA,
                    pdns_library_sha256={
                        f'{directory.parents[3].name}/{library.name}': auth.sha256(library)
                        for directory in args.library_dir
                        for library in sorted(directory.glob('*.so*'))
                    },
                    authority_files_sha256={k: auth.sha256(v) for k, v in files.items()},
                    **result)
    if args.source_commit:
        evidence['source_commit'] = args.source_commit
        evidence['runtime_source'] = {
            'schema': 1,
            'objects': objects(PROJECT, args.source_commit),
        }
        validate_runtime_source(
            evidence['runtime_source'], PROJECT, args.source_commit,
            require_current=not args.historical_source,
        )
    print(json.dumps(evidence, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
