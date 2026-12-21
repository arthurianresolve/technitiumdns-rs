"""Warm parent DS replacement on a persistent strict resolver and native MTL-NSD DoT authority."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from check_bind_ipv6_forwarding import CLIENT_ECS, HOST, HYBRID, SOURCE, service, tls_control
from check_bind_parent_ds import ROOT, sha256, wait_port
from check_mtl_dot import (
    PARENTS, PEER, RESOLVER, authority_question, build_fixture_daemon, check_fixtures,
    check_nsd_build, check_replies, configure, ds_fields, fixture_hashes, prepare_tls,
)
from check_mtl_forks import FIXTURE, LEAF, PINS, ZONE, clean_source, exchange
from check_mtl_rollover import signature_observations
from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option
from compare_resolver_validation import same_record
from policy_report_wire import record_sections
from replay_native_ecs_private import parse_ecs_option
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source

FIXED_CONTROLS = ROOT / 'evidence/s05/pq-dnssec-mtl-dot-50d220c.json'
TRANSITION = ROOT / 'evidence/s05/fixtures/q044-mtl-ds-transition'
PARENTS_BY_SERIAL = [PARENTS / 'example.zone', TRANSITION / 'mismatched.zone', TRANSITION / 'restored.zone']
CHILD_TTL = 8
PARENT_TTL = 2
FAILURE_TTL = 10
SECOND = 1_000_000_000
COLD = ('::1', 15355)
PHASES = ('prime', 'mismatched-warm', 'mismatched-cold', 'mismatched-expired',
          'restored-warm', 'restored-cold', 'restored-expired')


def short_ttl(text, ttl):
    # Reduce the served TTL while preserving every RRSIG Original TTL and signed byte.
    return re.sub(r'^(\S+\s+)60(\s+IN\s+)', rf'\g<1>{ttl}\2', text, flags=re.MULTILINE)


def ds_wire(path):
    (tag, algorithm, digest_type, digest), = ds_fields(path, ZONE)
    return (struct.pack('!HBB', int(tag), int(algorithm), int(digest_type)) + bytes.fromhex(digest)).hex()


def observed_parent(context):
    records = []
    for owner, kind in [('example.', 6), (ZONE, 43)]:
        wire = authority_question(context, owner, kind, 0x5400 + kind)
        flags, = struct.unpack_from('!H', wire, 2)
        require(flags & 0x840f == 0x8400, 'parent control requires an authoritative NOERROR reply')
        rr, = [r for r in record_sections(wire)[0] if r.owner + '.' == owner and r.kind == kind and r.dns_class == 1]
        records.append(rr)
    soa, ds = records
    return dict(serial=struct.unpack_from('!I', soa.data, len(soa.data) - 20)[0], ds=ds.data.hex(), ttl=ds.ttl)


def replace_zonefile(target, text):
    temp = target.with_suffix('.next')
    temp.write_text(text)
    # NSD compares zonefile mtimes at whole-second resolution.
    stamp = int(target.stat().st_mtime) + 1
    os.utime(temp, (stamp, stamp))
    temp.replace(target)


def publish(root, authority, context, serial):
    path = PARENTS_BY_SERIAL[serial - 1]
    if serial > 1:
        target = root / 'parent.zone'
        replace_zonefile(target, short_ttl(path.read_text(), PARENT_TTL))
        authority.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(authority.poll() is None, 'authority exited during parent publication')
        start = time.monotonic_ns()
        parent = observed_parent(context)
        if parent == dict(serial=serial, ds=ds_wire(path), ttl=PARENT_TTL):
            return dict(parent, start_ns=start, finish_ns=time.monotonic_ns())
        time.sleep(0.05)
    raise TimeoutError(f'authority did not publish parent serial {serial}')


def read_leaf(endpoint, phase, family, host):
    address = ipaddress.ip_address(CLIENT_ECS[family][host])
    start = time.monotonic_ns()
    wire, row = exchange(endpoint, LEAF, 0x5500 + PHASES.index(phase),
                         options=ecs_option(address, address.max_prefixlen, 0))
    finish = time.monotonic_ns()
    answers, auth, extra = record_sections(wire)
    edns, = [r for r in extra if r.kind == 41]
    return dict(phase=phase, start_ns=start, finish_ns=finish, **row,
                ttl=[r.ttl for r in answers if r.kind == 1], ecs=parse_ecs_option(edns.data),
                signatures=signature_observations(wire, answers + auth))


def resolver_service(root, daemon, endpoint, env):
    return service([daemon, '--admin-listen', '[::1]:0', '--dns-listen', f'[::1]:{endpoint[1]}',
                    '--resolver-config', 'resolver.json', '--tls-require-hybrid'],
                   root, root / f'daemon-{endpoint[1]}.log', env)


def trial(nsd, daemon, family):
    require_isolated_namespace()
    subprocess.run(['ip', '-6', 'addr', 'add', SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        env = prepare_tls(root)
        parent_file = root / 'parent.zone'
        configure(root, 'valid', False, parent_path=parent_file)
        parent_file.write_text(short_ttl(PARENTS_BY_SERIAL[0].read_text(), PARENT_TTL))
        (root / 'mtl.zone').write_text(short_ttl(FIXTURE.read_text(), CHILD_TTL))
        config = root / 'resolver.json'
        data = json.loads(config.read_bytes())
        data['limits'] = dict(failure_secs=FAILURE_TTL, stale_secs=0, prefetch_trigger=0)
        config.write_text(json.dumps(data))
        context = ssl.create_default_context(cafile=root / 'ca.crt')
        context.set_alpn_protocols(['dot'])

        rows, parents, cold_pids = [], [], []
        with service([nsd, '-d', '-c', 'nsd.conf'], root, root / 'nsd.log',
                     dict(env, OPENSSL_CONF=str(root / 'openssl.cnf'))) as authority, resolver_service(root, daemon, RESOLVER, env) as warm:
            wait_port(PEER, authority)
            wait_port(RESOLVER, warm)
            require(Path(f'/proc/{authority.pid}/exe').samefile(nsd) and Path(f'/proc/{warm.pid}/exe').samefile(daemon),
                    'unexpected trial executable')
            tls = tls_control(root, 'tls', HYBRID)
            parents.append(publish(root, authority, context, 1))
            rows.append(read_leaf(RESOLVER, 'prime', family, 0))
            for serial, phase, lifetime in [(2, 'mismatched', CHILD_TTL), (3, 'restored', FAILURE_TTL)]:
                published = rows[-1]['finish_ns']
                expire_after = published + lifetime * SECOND
                parents.append(publish(root, authority, context, serial))
                time.sleep(max(0, (published + PARENT_TTL * SECOND - time.monotonic_ns()) / SECOND) + 0.15)
                rows.append(read_leaf(RESOLVER, phase + '-warm', family, 1))
                with resolver_service(root, daemon, COLD, env) as cold:
                    wait_port(COLD, cold)
                    require(Path(f'/proc/{cold.pid}/exe').samefile(daemon), 'cold control executable differs')
                    cold_pids.append(cold.pid)
                    rows.append(read_leaf(COLD, phase + '-cold', family, 1))
                time.sleep(max(0, (expire_after - time.monotonic_ns()) / SECOND) + 0.15)
                rows.append(read_leaf(RESOLVER, phase + '-expired', family, 0))
            require(authority.poll() is None and warm.poll() is None, 'persistent service exited')
            return dict(family=family, parents=parents, replies=rows, tls_control=tls,
                        pids=[authority.pid, warm.pid, *cold_pids], namespace=os.readlink('/proc/self/ns/net'),
                        outer=os.environ['TDNS_STALE_PARENT_NETNS'])


def verify_trial(result):
    family = result['family']
    require(family in (4, 6), 'invalid ECS family')
    controls = {}
    for trial_row in json.loads(FIXED_CONTROLS.read_bytes())['trials']:
        scenario = trial_row['scenario']
        if trial_row['family'] == family and not trial_row['observed'] and scenario in ('valid', 'bad_ds'):
            check_replies(trial_row)
            require(controls.setdefault(scenario, trial_row['replies'][:2]) == trial_row['replies'][:2],
                    'fixed DS repeats differ')
    rows = result['replies']
    parents = result['parents']
    require(len(parents) == 3 and [r['phase'] for r in rows] == list(PHASES), 'publication schedule differs')
    for serial, (parent, path) in enumerate(zip(parents, PARENTS_BY_SERIAL, strict=True), 1):
        require((parent['serial'], parent['ds'], parent['ttl']) == (serial, ds_wire(path), PARENT_TTL),
                'authority DS control differs')
    require(parents[0]['ds'] == parents[2]['ds'] != parents[1]['ds'], 'expected mismatch and restoration')
    ordered = [parents[0], rows[0], parents[1], *rows[1:4], parents[2], *rows[4:]]
    last_end = 0
    for event in ordered:
        start, end = event['start_ns'], event['finish_ns']
        require(type(start) is int and type(end) is int and last_end <= start < end, 'event timing differs')
        last_end = end
    for offset, lifetime in [(0, CHILD_TTL), (3, FAILURE_TTL)]:
        previous, warm, cold, expired = rows[offset:offset + 4]
        require(warm['start_ns'] >= previous['finish_ns'] + PARENT_TTL * SECOND
                and cold['finish_ns'] < previous['start_ns'] + lifetime * SECOND,
                'warm and cold controls did not isolate the cache lifetime')
        require(expired['start_ns'] >= previous['finish_ns'] + lifetime * SECOND,
                'expiry read preceded cache deadline')
    for row in rows:
        phase = row['phase']
        secure = phase in ('prime', 'mismatched-warm', 'restored-cold', 'restored-expired')
        host = int(phase.endswith(('-warm', '-cold')))
        expected = controls['valid' if secure else 'bad_ds'][host]
        actual = {k: v for k, v in row.items() if k not in ('phase', 'ttl', 'start_ns', 'finish_ns')}
        require(same_record(actual, expected), f'{phase}: incorrect DS transition outcome')
        if phase == 'mismatched-warm':
            # Publication and cache lookup occur within their client request intervals.
            age_min = (row['start_ns'] - rows[0]['finish_ns']) // SECOND
            age_max = (row['finish_ns'] - rows[0]['start_ns']) // SECOND
            ttl, = row['ttl']
            require(type(ttl) is int and 0 < CHILD_TTL - age_max <= ttl <= CHILD_TTL - age_min,
                    'cached answer did not age across DS expiry')
        else:
            require(row['ttl'] == ([CHILD_TTL] if secure else []), 'unexpected answer TTL')


def fixture_digests():
    return {**fixture_hashes(), **{str(p.relative_to(ROOT)): sha256(p) for p in [FIXED_CONTROLS, *PARENTS_BY_SERIAL[1:]]}}


def verify_schedule(record, fixtures, check_trial, process_count, *, require_current=True):
    commit = record['source_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'invalid measured revision')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    tools_tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip()
    require(record['case'] == 'S05-PQ-DNSSEC-002' and record['nsd_commit'] == PINS['nsd']
            and record['tools_tree'] == tools_tree and record['fixtures'] == fixtures
            and all(re.fullmatch(r'[0-9a-f]{64}', record[k]) for k in ('nsd_sha256', 'daemon_sha256')),
            'transition provenance differs')
    observed = set()
    for family, result in zip((4, 4, 6, 6), record['trials'], strict=True):
        require(result['family'] == family and result['namespace'] != result['outer']
                and all(re.fullmatch(r'net:\[[0-9]+\]', result[k]) for k in ('namespace', 'outer')),
                'repetition or namespace differs')
        require(result['tls_control'] == dict(protocol='TLSv1.3', group=HYBRID, alpn='dot', verification='0 (ok)'),
                'native DoT control differs')
        pids = result['pids']
        require(len(pids) == len(set(pids)) == process_count and all(type(pid) is int and pid > 0 for pid in pids)
                and observed.isdisjoint(pids), 'process identity reused')
        observed.update(pids)
        check_trial(result)


def verify(record, *, require_current=True):
    check_fixtures()
    verify_schedule(record, fixture_digests(), verify_trial, 4, require_current=require_current)


def capture_schedule(script, description, fixtures, run_trial, check_trial, check_record):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--nsd', required=True, type=lambda s: Path(s).resolve())
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--family', type=int, choices=(4, 6), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.daemon:
        print(json.dumps(run_trial(args.nsd, args.daemon.resolve(), args.family)))
        return
    inputs = ['tools/reference', *fixtures]
    commit = clean_source(inputs)
    runtime = capture_runtime_source(ROOT, commit)
    check_nsd_build(args.nsd, observed=False)
    daemon = build_fixture_daemon()
    daemon_sha, nsd_sha = sha256(daemon), sha256(args.nsd)
    trials = []
    for family in (4, 4, 6, 6):
        cmd = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', script,
               '--nsd', args.nsd, '--daemon', daemon, '--family', str(family)]
        result = json.loads(subprocess.check_output(cmd, timeout=60, env=dict(os.environ,
                            TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))))
        check_trial(result)
        trials.append(result)
    require(clean_source(inputs) == commit and (sha256(daemon), sha256(args.nsd)) == (daemon_sha, nsd_sha),
            'transition inputs changed during capture')
    record = dict(case='S05-PQ-DNSSEC-002', source_commit=commit, runtime_source=runtime, nsd_commit=PINS['nsd'],
                  tools_tree=subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT,
                                                     text=True).strip(), daemon_sha256=daemon_sha, nsd_sha256=nsd_sha,
                  fixtures=fixtures, trials=trials)
    check_record(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    capture_schedule(__file__, __doc__, fixture_digests(), trial, verify_trial, verify)
