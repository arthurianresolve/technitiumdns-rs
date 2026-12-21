"""Live algorithm-19 ZSK prepublication, rollover and recovery on loopback."""
import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time

from check_mtl_forks import (
    ABSENT, LEAF, NSD, PINS, ROOT, ZONE, build_binaries, clean_source,
    exchange, nsd_command, path_bytes, require, require_isolated_namespace, rust_command,
    service, sha256, unbound_command, wait_port, zone_anchor,
)
from policy_report_wire import record_sections
from runtime_source import capture_runtime_source, validate_runtime_source

FIXTURES = ROOT / 'evidence/s05/fixtures/q044-mtl-rollover'
PHASES = ('old', 'published', 'active', 'retired', 'recovered')
GUARD = 'guard.' + ZONE
RUST = ('127.0.0.1', 18554)
UNBOUND = ('127.0.0.1', 18555)


def key_id(data):
    total = sum(byte << (8 if i % 2 == 0 else 0) for i, byte in enumerate(data))
    return [(total + (total >> 16)) & 65535, hashlib.sha256(data).hexdigest()]


def keys_from_zone(text, *, ttl=3):
    keys = []
    for line in text.splitlines():
        fields = line.partition(';')[0].split()
        if fields[3] == 'DNSKEY':
            flags, protocol, algorithm = map(int, fields[4:7])
            require(fields[0] == ZONE and fields[1:3] == [str(ttl), 'IN'] and protocol == 3 and algorithm == 19,
                    'unexpected DNSKEY owner, lifetime or algorithm')
            data = struct.pack('!HBB', flags, protocol, algorithm) + base64.b64decode(fields[7], validate=True)
            keys.append(key_id(data))
    return sorted(keys)


def signature_observations(wire, records):
    signatures = []
    for rr in records:
        if rr.kind == 46:
            raw, path_len = path_bytes(wire, rr)
            signatures.append(dict(owner=rr.owner + '.', covered=int.from_bytes(rr.data[:2]), tag=int.from_bytes(rr.data[16:18]),
                                   sid=raw[2:34].hex(), full=len(raw) > path_len,
                                   path_sha256=hashlib.sha256(raw[:path_len]).hexdigest(),
                                   sha256=hashlib.sha256(raw).hexdigest()))
    return signatures


def query(endpoint, owner, ident, kind=1):
    wire, row = exchange(endpoint, owner, ident, kind=kind)
    answers, auth, _ = record_sections(wire)
    signatures = signature_observations(wire, answers + auth)
    return dict(rcode=row['rcode'], ad=row['ad'], aa=row['aa'], tc=row['tc'], ede=row['ede'],
                addresses=row['addresses'], keys=sorted(key_id(rr.data) for rr in answers if rr.kind == 48),
                signatures=signatures, repeated=row['repeated_ladder_bytes'])


def authority_serial():
    wire, row = exchange(NSD, ZONE, 100, kind=6)
    require(row['aa'] and row['rcode'] == 0, 'missing authoritative SOA')
    soa, = [rr for rr in record_sections(wire)[0] if rr.kind == 6 and rr.owner + '.' == ZONE]
    return struct.unpack_from('!I', soa.data, len(soa.data) - 20)[0]


def install_zone(root, text, serial, nsd):
    temp = root / 'next.zone'
    temp.write_text(text)
    temp.replace(root / 'signed.zone')
    nsd.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        require(nsd.poll() is None, 'authority exited during reload')
        if authority_serial() == serial:
            return
        time.sleep(0.05)
    raise TimeoutError(f'authority did not publish SOA serial {serial}')


def trial(binaries):
    require_isolated_namespace()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        initial = (FIXTURES / 'old.zone').read_text()
        anchor, ds = zone_anchor(initial)
        (root / 'signed.zone').write_text(initial)
        with service(nsd_command(root, binaries['nsd']), root, root / 'nsd.log', os.environ) as nsd:
            wait_port(NSD, nsd)
            with service(rust_command(root, binaries['daemon'], anchor, ds), root, root / 'rust.log', os.environ) as rust, \
                 service(unbound_command(root, binaries['unbound'], anchor, False, port=UNBOUND[1]),
                         root, root / 'unbound.log', os.environ) as unbound:
                wait_port(RUST, rust)
                wait_port(UNBOUND, unbound)
                processes = {'daemon': rust, 'nsd': nsd, 'unbound': unbound}
                require(all(Path(f'/proc/{proc.pid}/exe').samefile(binaries[k]) for k, proc in processes.items()),
                        'unexpected running executable')
                phases = []
                for serial, phase in enumerate(PHASES, 1):
                    zone = (FIXTURES / f'{phase}.zone').read_text()
                    if serial > 1:
                        install_zone(root, zone, serial, nsd)
                        # Avoid accepting a previous answer or DNSKEY from the
                        # three-second cache. Unbound's default bogus TTL is 60 s.
                        time.sleep(61 if phase == 'recovered' else 5)
                    started = time.monotonic_ns()
                    clients = {}
                    for role, endpoint in [('authority', NSD), ('rust', RUST), ('unbound', UNBOUND)]:
                        clients[role] = dict(leaf=query(endpoint, LEAF, 201),
                                             keys=query(endpoint, ZONE, 202, 48),
                                             guard=query(endpoint, GUARD, 203),
                                             denial=query(endpoint, ABSENT, 204))
                    phases.append(dict(phase=phase, serial=authority_serial(), start_ns=started,
                                       finish_ns=time.monotonic_ns(), clients=clients))
                require(all(proc.poll() is None for proc in processes.values()), 'service exited during rollover')
                return dict(pids={k: proc.pid for k, proc in processes.items()}, phases=phases,
                            namespace=os.readlink('/proc/self/ns/net'), outer=os.environ['TDNS_STALE_PARENT_NETNS'])


def zone_signatures(text, *, ttl=3):
    """Expand fixture paths using only the signed ladder for their key and SID."""
    kinds = {'A': 1, 'NS': 2, 'SOA': 6, 'NSEC': 47, 'DNSKEY': 48}
    paths, ladders = {}, {}
    for line in text.splitlines():
        fields = line.partition(';')[0].split()
        if fields[3] != 'RRSIG':
            continue
        require(fields[1:3] == [str(ttl), 'IN'] and fields[5] == '19' and fields[11] == ZONE,
                'fixture signature TTL, algorithm or signer differs')
        raw = base64.b64decode(fields[12], validate=True)
        end = 76 + 16 * int.from_bytes(raw[74:76])
        require(end <= len(raw), 'short fixture authentication path')
        tag, sid = int(fields[10]), raw[2:34].hex()
        paths[fields[0], kinds[fields[4]], tag] = raw[:end], sid
        if end < len(raw):
            ladder = raw[end:]
            require(ladders.setdefault((tag, sid), ladder) == ladder, 'ambiguous fixture ladder')
    result = {}
    for (owner, kind, tag), (path, sid) in paths.items():
        for full in (False, True):
            raw = path + (ladders[tag, sid] if full else b'')
            result[owner, kind, tag, full] = dict(owner=owner, covered=kind, tag=tag, full=full,
                                                  sid=sid, path_sha256=hashlib.sha256(path).hexdigest(),
                                                  sha256=hashlib.sha256(raw).hexdigest())
    return result


def check_run(run, *, baseline):
    require(set(run['pids']) == {'daemon', 'nsd', 'unbound'}
            and all(type(pid) is int and pid > 0 for pid in run['pids'].values())
            and all(re.fullmatch(r'net:\[[0-9]+\]', run[k]) for k in ('namespace', 'outer'))
            and run['namespace'] != run['outer'], 'rollover processes or isolation differ')
    previous = None
    for serial, (phase, row) in enumerate(zip(PHASES, run['phases'], strict=True), 1):
        require(row['phase'] == phase and row['serial'] == serial
                and 0 < row['start_ns'] < row['finish_ns'], 'rollover phase, serial or timing differs')
        if previous is not None:
            wait = 60 if phase == 'recovered' else 3
            require(row['start_ns'] - previous >= wait * 1_000_000_000, 'previous cache lifetime still active')
        previous = row['finish_ns']
        zone = (FIXTURES / f'{phase}.zone').read_text()
        expected = zone_signatures(zone)
        keys = keys_from_zone(zone)
        old, new, ksk = 8124, 53749, 11117
        published = [old] if phase == 'old' else [old, new] if phase in ('published', 'active') else [new]
        require([tag for tag, _ in keys] == sorted([ksk, *published]), 'fixture DNSKEY transition differs')
        primary = old if phase in ('old', 'published') else new
        guard = new if phase == 'recovered' else old
        require(set(row['clients']) == {'authority', 'rust', 'unbound'}, 'missing rollover observer')
        for role, client in row['clients'].items():
            aa = role == 'authority'
            require(list(client) == ['leaf', 'keys', 'guard', 'denial'], 'client query order differs')
            for name, response in client.items():
                denial = name == 'denial'
                bogus_guard = phase == 'retired' and name == 'guard' and not aa
                old_failure = baseline and role == 'rust' and denial and phase in ('active', 'retired')
                bogus = bogus_guard or old_failure
                addresses = {'leaf': [f'192.0.2.{30 + serial}'], 'guard': ['192.0.2.40']}
                require(response['rcode'] == (2 if bogus else 3 if denial else 0)
                        and response['aa'] is aa and response['ad'] is (not aa and not bogus)
                        and response['tc'] is False
                        and response['ede'] == ([6] if bogus and role == 'rust' else [])
                        and response['addresses'] == ([] if bogus else addresses.get(name, []))
                        and response['keys'] == (keys if name == 'keys' else []),
                        f'{phase}/{role}/{name}: DNSSEC outcome or published keys differ: {response}')
                sigs = response['signatures']
                if bogus:
                    require(not sigs, 'bogus reply carried proofs')
                    continue
                require(response['repeated'] == 0, 'reply duplicated a ladder')
                emitted = set()
                for sig in sigs:
                    identity = (sig['owner'], sig['covered'], sig['tag'], sig['full'])
                    fixture = expected.get(identity)
                    # The warm Unbound fork may attach a different ladder to its
                    # supplemental SOA under the retired ZSK. Check the path and
                    # SID and require a separate current-key SOA below.
                    if (role == 'unbound' and phase == 'retired' and denial
                            and identity == (ZONE, 6, old, True) and fixture is not None):
                        require(re.fullmatch(r'[0-9a-f]{64}', sig['sha256']), 'invalid ladder digest')
                        fixture = dict(fixture, sha256=sig['sha256'])
                    require(fixture == sig, f'{phase}/{role}/{name}: signature differs: {sig}')
                    ladder = (sig['tag'], sig['sid'])
                    require(sig['full'] or ladder in emitted, 'condensed path preceded its signed ladder')
                    emitted.add(ladder)
                if denial:
                    if role == 'rust':
                        require(all(sig['tag'] in published for sig in sigs),
                                'denial retained an unverified alternative')
                    kinds = {sig['covered'] for sig in sigs}
                    require(kinds == {6, 47} and any(s['covered'] == 47 and s['tag'] == primary for s in sigs)
                            and any(s['covered'] == 6 and s['tag'] in published for s in sigs),
                            'missing signed denial')
                else:
                    owner, kind, tag = {'leaf': (LEAF, 1, primary), 'guard': (GUARD, 1, guard),
                                        'keys': (ZONE, 48, ksk)}[name]
                    require(sigs and sigs[0] == expected[owner, kind, tag, True],
                            'standalone signature or signing key differs')


def verify(record, *, baseline=False, require_current=True):
    commit = record['source_commit']
    require(record['case'] == 'S05-PQ-DNSSEC-002' and re.fullmatch(r'[0-9a-f]{40}', commit),
            'rollover source or case differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current and not baseline)
    tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip()
    require(record['tools_tree'] == tree and record['forks'] == PINS
            and set(record['binaries']) == {'daemon', 'nsd', 'unbound'}
            and all(re.fullmatch(r'[a-f0-9]{64}', digest) for digest in record['binaries'].values())
            and record['fixtures'] == {p: sha256(FIXTURES / f'{p}.zone') for p in PHASES},
            'rollover builds or fixtures differ')
    first, repeat = record['runs']
    for run in (first, repeat):
        check_run(run, baseline=baseline)
    require(len(set(first['pids'].values()) | set(repeat['pids'].values())) == 6, 'rollover process reused')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument('--' + role, type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument('--child-daemon', type=lambda s: Path(s).resolve(), help=argparse.SUPPRESS)
    parser.add_argument('--expect-old-denial-failure', action='store_true',
                        help='require the historical signed-child denial failure')
    args = parser.parse_args()
    if args.child_daemon:
        print(json.dumps(trial(dict(daemon=args.child_daemon, nsd=args.nsd, unbound=args.unbound))))
        return
    inputs = ['tools/reference', str(FIXTURES.relative_to(ROOT))]
    commit = clean_source(inputs)
    snapshot = capture_runtime_source(ROOT, commit)
    binaries = build_binaries(args.nsd, args.unbound)
    digests = {k: sha256(v) for k, v in binaries.items()}
    raw_dir = ROOT / '.reference/mtl-rollover-runs'
    raw_dir.mkdir(parents=True, exist_ok=True)
    capture_dir = Path(tempfile.mkdtemp(prefix='run-', dir=raw_dir))
    print(f'Isolated observations: {capture_dir}', file=sys.stderr)
    runs = []
    for repeat in ('first', 'repeat'):
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', __file__,
                   '--child-daemon', binaries['daemon'], '--nsd', args.nsd, '--unbound', args.unbound]
        raw = subprocess.check_output(command, timeout=160,
                                      env=dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
        (capture_dir / f'{repeat}.json').write_bytes(raw)
        run = json.loads(raw)
        check_run(run, baseline=args.expect_old_denial_failure)
        runs.append(run)
    require(clean_source(inputs) == commit and digests == {k: sha256(v) for k, v in binaries.items()},
            'rollover inputs changed during capture')
    record = dict(case='S05-PQ-DNSSEC-002', source_commit=commit, runtime_source=snapshot, forks=PINS,
                  tools_tree=subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'],
                                                     cwd=ROOT, text=True).strip(),
                  binaries=digests, fixtures={p: sha256(FIXTURES / f'{p}.zone') for p in PHASES}, runs=runs)
    verify(record, baseline=args.expect_old_denial_failure)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
