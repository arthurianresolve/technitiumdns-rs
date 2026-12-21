"""Compare two DNSSEC validators against the same algorithm-18 authority in isolated namespaces."""
import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import check_powerdns_authority as auth
from compare_policy_lists import require
from runtime_source import capture_runtime_source, validate_runtime_source


REC_VERSION = '5.6.0-alpha0.215.master.g3c046737b'
REC_SHA = '439f51df8ae7e647ac76c58ecd5c1ffa7248091008727436ef36049299a4dbf8'
REC_ADDR = ('127.0.0.1', 15355)
ALIAS = 'alias.' + auth.ZONE
MISSING_ALIAS = 'missing-alias.' + auth.ZONE
NODATA_ALIAS = 'nodata-alias.' + auth.ZONE
V6_ONLY = 'v6-only.' + auth.ZONE
CASES = (*auth.CASES, 'online-nsec3')
ACTORS = ('recursor', 'ordinary', 'strict')


def configure(folder, key):
    rdata = b'\x01\x01\x03\x0f' + key
    ds = f'{auth.key_id(rdata)[0]} 15 2 {hashlib.sha256(bytes(1) + rdata).hexdigest()}'
    (folder / 'recursor.yml').write_text(f"""
dnssec:
  validation: validate
  trustanchors:
    - name: .
      dsrecords: ["{ds}"]
incoming:
  listen: ["{REC_ADDR[0]}:{REC_ADDR[1]}"]
  allow_from: ["127.0.0.0/8"]
outgoing:
  source_address: ["127.0.0.23"]
  dont_query: []
recursor:
  threads: 1
  serve_rfc6761: false
  security_poll_suffix: ""
  socket_dir: "{folder}"
  forward_zones:
    - zone: .
      forwarders: ["{auth.PEER[0]}:{auth.PEER[1]}"]
packetcache:
  disable: true
""")
    route = dict(mode='udp', address=f'{auth.PEER[0]}:{auth.PEER[1]}', source='127.0.0.22',
                 validate=True, fixture_key=list(key))
    views = [dict(clients=f'127.0.0.{n}/32', default=route, require_pq_dnssec=n == 32) for n in (31, 32)]
    (folder / 'resolver.json').write_text(json.dumps(dict(views=views)))


def schedule(scenario):
    rows = [('cold', auth.LEAF, True, False), ('tcp', auth.LEAF, False, False),
            ('warm', auth.LEAF, False, False), ('absent', auth.ABSENT, False, False),
            ('absent-warm', auth.ABSENT, False, False), ('cd', auth.LEAF, False, True)]
    if scenario.startswith('online'):
        for label, name in [('alias', ALIAS), ('missing-alias', MISSING_ALIAS)]:
            rows.extend((label + suffix, name, False, False) for suffix in ('', '-warm'))
    if scenario == 'online-nsec3':
        rows.extend((label, NODATA_ALIAS, False, False) for label in ('nodata-alias', 'nodata-alias-warm'))
    return rows


def response(packet):
    row = auth.summary(packet)
    answers = auth.record_sections(packet)[0]
    return {**{k: row[k] for k in ('rcode', 'ad', 'aa', 'cd', 'tc', 'ede', 'addresses', 'answer', 'authority', 'size')},
            'cnames': [[r.owner, auth.read_name(packet, r.offset)[0]] for r in answers if r.kind == 5],
            'proofs': [[s['owner'], s['covered'], s['alg']] for s in row['signatures']]}


def trial(prefix, binary, daemon, scenario, root):
    auth.require_isolated_namespace()
    files = auth.package_files(prefix)
    authority = root / 'auth'
    authority.mkdir()
    auth.setup_database(authority, files)
    key = base64.b64decode(auth.setup_zones(authority, files, 'online' if scenario == 'online-nsec3' else scenario), validate=True)
    require(len(key) == 32, 'unexpected synthetic root DNSKEY')
    if scenario.startswith('online'):
        with (authority / 'zone2').open('a') as zone:
            zone.write(f'{ALIAS} 60 IN CNAME {auth.LEAF}\n{MISSING_ALIAS} 60 IN CNAME {auth.ABSENT}\n')
    if scenario == 'online-nsec3':
        with (authority / 'zone2').open('a') as zone:
            zone.write(f'{NODATA_ALIAS} 60 IN CNAME {V6_ONLY}\n{V6_ONLY} 60 IN AAAA 2001:db8::18\n')
        subprocess.run([files['util'], f'--config-dir={authority}', 'zone', 'set-nsec3', auth.ZONE, '1 0 0 -'],
                       capture_output=True, check=True, timeout=8)
    configure(root, key)
    rust = [daemon, '--resolver-config', 'resolver.json', '--admin-listen', '127.0.0.1:0',
            '--dns-listen', f'{auth.RESOLVER[0]}:{auth.RESOLVER[1]}']
    with (auth.service([files['server'], f'--config-dir={authority}'], root, root/'peer.log', os.environ) as peer,
          auth.service([binary, f'--config-dir={root}'], root, root/'rec.log', os.environ) as rec,
          auth.service(rust, root, root/'daemon.log', os.environ) as resolver):
        for addr, proc, exe in [(auth.PEER, peer, files['server']), (REC_ADDR, rec, binary), (auth.RESOLVER, resolver, daemon)]:
            auth.wait_port(addr, proc)
            require(Path(f'/proc/{proc.pid}/exe').samefile(exe), 'unexpected running binary')
        start = auth.counters(files['control'], authority)
        rows = []
        for actor in ACTORS:
            endpoint = REC_ADDR if actor == 'recursor' else auth.RESOLVER
            source = '127.0.0.32' if actor == 'strict' else '127.0.0.31'
            for label, name, udp, cd in schedule(scenario):
                packet = auth.ask(endpoint, name, 1, 200 + len(rows), udp=udp, cd=cd, source=source)
                rows.append(dict(actor=actor, step=label, response=response(packet),
                                 counts=auth.counters(files['control'], authority)))
        return dict(scenario=scenario, pids=[peer.pid, rec.pid, resolver.pid], start=start, rows=rows,
                    queries=auth.peer_queries(root/'peer.log'), namespace=os.readlink('/proc/self/ns/net'),
                    outer=os.environ['TDNS_STALE_PARENT_NETNS'])


def check_reply(row, scenario, actor, name, udp, cd, label, before):
    bad_ds = scenario in ('online-bad-ds', 'bad_ds')
    mixed = scenario in ('mixed', 'mixed_bad_pq', 'pqonly_valid', 'pqonly_bad_pq')
    nxdomain = name in (auth.ABSENT, MISSING_ALIAS)
    denial = nxdomain or name == NODATA_ALIAS
    broken_alias = before and actor != 'recursor' and name == MISSING_ALIAS
    bad_leaf = scenario == 'bad_leaf' or (actor == 'strict' and scenario in ('mixed_bad_pq', 'pqonly_bad_pq'))
    bogus = bad_ds or (bad_leaf and not denial) or broken_alias
    error = bogus and not cd
    tc = udp and not error
    rcode = 2 if error else 3 if nxdomain else 0
    ede = [9 if actor == 'recursor' and bad_ds else 6] if bogus else []
    if actor == 'recursor' and label == 'absent-warm' and scenario != 'online-nsec3':
        ede = [29]  # PowerDNS labels cached negative answers with RFC 8914/IANA EDE 29.
    require(type(row['rcode']) is int and row['rcode'] == rcode and row['ad'] is (not bogus)
            and row['tc'] is tc and row['cd'] is cd and row['aa'] is False
            and row['ede'] == ede, f'{actor} {scenario} {label}: validation or EDE differs')
    proofs = []
    answers = []
    authority = []
    addresses = []
    aliases = []
    if not error and not tc:
        algorithms = [15, 18] if mixed else [18]
        if not denial:
            answers.append(1)
            addresses.append('192.0.2.18' if scenario.startswith('online') else '192.0.2.81')
            proofs.extend([auth.LEAF[:-1], 1, alg] for alg in algorithms)
        if name in (ALIAS, MISSING_ALIAS, NODATA_ALIAS):
            answers.append(5)
            target = {ALIAS: auth.LEAF, MISSING_ALIAS: auth.ABSENT, NODATA_ALIAS: V6_ONLY}[name]
            aliases.append([name[:-1], target[:-1]])
            proofs.append([name[:-1], 5, 18])
        answers.extend([46] * len(proofs))
        if denial and scenario == 'online-nsec3':
            # Unsalted, zero-iteration hashes of the existing fixture owners
            # covering the absent name/wildcard or matching the AAAA-only name.
            owners = [auth.ZONE, ALIAS] if nxdomain else [V6_ONLY]
            authority = sorted([6, 46] + [46, 50] * len(owners))
            proofs.append([auth.ZONE[:-1], 6, 18])
            for owner in owners:
                label_hash = base64.b32hexencode(hashlib.sha1(auth.wire_name(owner)).digest()).decode().lower()
                proofs.append([label_hash + '.' + auth.ZONE[:-1], 50, 18])
        elif denial:
            authority = [6] + [46] * (2 * len(algorithms)) + [47]
            proofs.extend([auth.ZONE[:-1], kind, alg] for kind in (6, 47) for alg in algorithms)
    require(row['addresses'] == addresses and row['cnames'] == aliases
            and row['answer'] == sorted(answers) and row['authority'] == authority
            and sorted(row['proofs']) == sorted(proofs) and 12 <= row['size'] <= (1232 if udp else 65535),
            f'{actor} {scenario} {label}: answer or denial material differs')


def check_trial(trial, before):
    scenario = trial['scenario']
    counts = trial['start']
    keys = {'udp-queries', 'tcp-queries'}
    require(set(counts) == keys and all(type(n) is int and n == 0 for n in counts.values()),
            'authority baseline missing')
    pos = 0
    requests = [(actor, *step) for actor in ACTORS for step in schedule(scenario)]
    for row, (actor, label, name, udp, cd) in zip(trial['rows'], requests, strict=True):
        require((row['actor'], row['step']) == (actor, label), 'missing resolver or query')
        check_reply(row['response'], scenario, actor, name, udp, cd, label, before)
        end = row['counts']
        require(set(end) == keys and all(type(n) is int and n >= counts[k] for k, n in end.items()),
                'authority counters decreased or missing')
        phase = trial['queries'][pos:sum(end.values())]
        require(Counter(q[0] for q in phase) == Counter(
            udp=end['udp-queries'] - counts['udp-queries'], tcp=end['tcp-queries'] - counts['tcp-queries']),
            'peer log and counters disagree')
        counts = end
        pos += len(phase)
        # Recursor may asynchronously refresh the root NS set between queries.
        work = [q for q in phase if q != ['udp', '127.0.0.23', '.', 'NS']]
        require(all(q[1] == ('127.0.0.23' if actor == 'recursor' else '127.0.0.22')
                    for q in work), 'peer work belongs to another resolver')
        if label == 'cold':
            require([q[0] for q in work if q[2:] == [name[:-1], 'A']][:2] == ['udp', 'tcp']
                    and {('example.test', 'DNSKEY'), ('example.test', 'DS'), ('test', 'DNSKEY'),
                         ('test', 'DS'), ('.', 'DNSKEY')} <= {(q[2], q[3]) for q in work},
                    'missing TCP fallback or trust chain')
        elif label.endswith('warm'):
            if actor == 'recursor' and scenario == 'online-nsec3' and name in (auth.ABSENT, MISSING_ALIAS):
                require(work == [[transport, '127.0.0.23', auth.ABSENT[:-1], 'A']
                                 for transport in ('udp', 'tcp')], 'NSEC3 negative repeat differs')
            else:
                require(not work, f'{actor} {scenario} {label}: warm lookup reached authority')
    require(pos == len(trial['queries']), 'unattributed peer work')


def verify(record, *, before=False, require_current=False):
    revision = record['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', revision) and record['case'] == 'S05-PQ-DNSSEC-001'
            and record['tools_tree'] == git('rev-parse', f'{revision}:tools/reference')
            and record['authority_files'] == auth.FILES and record['recursor_sha256'] == REC_SHA
            and record['recursor_version'] == REC_VERSION and record['pdns_commit'] == auth.PIN
            and record['fixtures'] == auth.fixtures() and re.fullmatch('[a-f0-9]{64}', record['daemon_sha256'])
            and record['runtime_source'] is not None, 'resolver comparison provenance differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', revision, 'HEAD'], cwd=auth.ROOT, check=True)
    validate_runtime_source(record['runtime_source'], auth.ROOT, revision, require_current=require_current)
    old_source = git('rev-parse', 'e705086:vendor/hickory-net/src/dnssec/mod.rs')
    require((git('rev-parse', f'{revision}:vendor/hickory-net/src/dnssec/mod.rs') == old_source) is before,
            'alias denial expectation differs from measured runtime')
    pids = set()
    for scenario, pair in zip(('online',) if before else CASES, record['pairs'], strict=True):
        require(len(pair) == 2, 'missing independent repetition')
        for trial in pair:
            ids = trial['pids']
            require(trial['scenario'] == scenario and all(re.fullmatch(r'net:\[[0-9]+\]', trial[k])
                    for k in ('namespace', 'outer')) and trial['namespace'] != trial['outer']
                    and len(ids) == len(set(ids)) == 3 and all(type(n) is int and n > 0 for n in ids)
                    and pids.isdisjoint(ids), 'reused process or incorrect trial identity')
            pids.update(ids)
            check_trial(trial, before)


def git(*args):
    return subprocess.check_output(['git', *args], cwd=auth.ROOT, text=True).strip()


def capture(prefix, binary, before):
    sources = ['tools/reference', str(auth.FIXTURES.relative_to(auth.ROOT))]
    commit = auth.clean_source(sources)
    runtime = capture_runtime_source(auth.ROOT, commit)
    files = auth.package_files(prefix)
    require({k: auth.sha256(v) for k, v in files.items()} == auth.FILES and auth.sha256(binary) == REC_SHA,
            'unexpected PowerDNS executables or backend')
    with tempfile.TemporaryDirectory() as work:
        version = subprocess.run([binary, f'--config-dir={work}', '--version'], text=True, capture_output=True, check=True)
        require(REC_VERSION in version.stdout + version.stderr and 'libcrypto-mldsa44' in version.stdout + version.stderr,
                'PowerDNS Recursor lacks the expected build feature or version')
    daemon = auth.build_fixture_daemon()
    daemon_digest = auth.sha256(daemon)
    env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    pairs = []
    for scenario in (('online',) if before else CASES):
        cmd = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', __file__,
               '--child', scenario, '--authority-prefix', prefix, '--recursor', binary, '--daemon', daemon]
        pair = [json.loads(subprocess.check_output(cmd, timeout=40, env=env)) for _ in range(2)]
        pairs.append(pair)
    require(auth.clean_source(sources) == commit and auth.sha256(daemon) == daemon_digest
            and {k: auth.sha256(v) for k, v in files.items()} == auth.FILES and auth.sha256(binary) == REC_SHA,
            'source or binary changed during capture')
    record = dict(case='S05-PQ-DNSSEC-001', source_commit=commit, runtime_source=runtime,
                  tools_tree=git('rev-parse', f'{commit}:tools/reference'), recursor_sha256=REC_SHA,
                  authority_files=auth.FILES, recursor_version=REC_VERSION, pdns_commit=auth.PIN,
                  fixtures=auth.fixtures(), daemon_sha256=daemon_digest, pairs=pairs)
    verify(record, before=before, require_current=True)
    print(json.dumps(record, separators=(',', ':')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--authority-prefix', type=Path, required=True)
    parser.add_argument('--recursor', type=Path, required=True)
    parser.add_argument('--before', action='store_true', help='reproduce the pre-correction alias failure')
    parser.add_argument('--child', choices=CASES, help=argparse.SUPPRESS)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    prefix, binary = args.authority_prefix.resolve(), args.recursor.resolve()
    if args.child:
        with tempfile.TemporaryDirectory() as work:
            print(json.dumps(trial(prefix, binary, args.daemon.resolve(), args.child, Path(work))))
        return
    capture(prefix, binary, args.before)


if __name__ == '__main__':
    main()
