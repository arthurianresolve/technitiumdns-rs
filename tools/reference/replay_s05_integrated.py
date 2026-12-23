"""Repeat signed resolver cases with a live co-hosted authoritative zone."""

import argparse
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys

import replay_daemon_dnssec as dnssec
import replay_signed_routes as signed
from policy_report_wire import sections
from replay_resolver_service import receive, require, send
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
NAME = 'probe.control.test'
ADDRESS = bytes([192, 0, 2, 77])
base_daemon = dnssec.daemon
process_ids = []


@contextlib.contextmanager
def integrated_daemon(peer, **options):
    zone = options.pop('zone', None)
    require('manifest' not in options and 'processes' not in options,
            'signed replay daemon configuration changed')
    local = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                 records=[dict(name=name + '.', type='A', value='192.0.2.77', ttl=60)
                          for name in ('ns.control.test', NAME)])
    manifest = dict(generation=1, zones=[local] + ([zone] if zone is not None else []))
    processes = []
    with base_daemon(peer, manifest=manifest, processes=processes, **options) as (client, listener):
        sent = send(client, NAME, 65500)
        wire = bytes.fromhex(receive(client, sent)['response_hex'])
        answers, authorities, additional = sections(wire, answer_owner=NAME)
        require(wire[2:4] == bytes.fromhex('8580') and
                answers == [(1, 60, ADDRESS)] and not authorities and
                additional == [(41, 0, b'')], 'co-hosted authority control differs')
        process_ids.append(processes[0].pid)
        yield client, listener


def capture(args):
    require([line.split(':', 1)[0].strip()
             for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'run the integrated replay in an isolated loopback namespace')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    from observe_s05_cache import sha
    output = io.StringIO()
    dnssec.daemon = integrated_daemon
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), '--validation']
    with contextlib.redirect_stdout(output):
        signed.main()
    lines = output.getvalue().splitlines()
    require(len(process_ids) == len(set(process_ids)) == 47,
            'signed integrated daemon case count or process identity differs')
    record = dict(schema=1, case_ids=['S05-VALIDATION', 'S05-STALE-001', 'S05-STALE-002'],
                  source_commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer),
                  feature='tdns-resolver/fixture-roots', target='x86_64-unknown-linux-gnu',
                  source_sha256={str(path): sha(ROOT / path) for path in (
                      Path(__file__).relative_to(ROOT), Path('tools/reference/replay_signed_routes.py'),
                      Path('tools/reference/replay_daemon_dnssec.py'),
                      Path('tools/resolver-spike/Cargo.lock'))},
                  process_ids=process_ids, local_authority_controls=len(process_ids), results=lines)
    record['fixtures_sha256'] = {
        'evidence/s05/resolver-' + name + '-' + kind + '.json':
            sha(ROOT / ('evidence/s05/resolver-' + name + '-' + kind + '.json'))
        for name in ('iterative', 'validation', 'signed-stale', 'signed-stale-expiry',
                     'signed-stale-retry', 'signed-stale-aaaa')
        for kind in ('inputs', 'reference')}
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    capture(parser.parse_args())
