"""Record current native DO/signature replies using the frozen signed-route checks."""

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys

from observe_s05_cache import sha
from policy_report_wire import record_sections
import replay_daemon_dnssec as dnssec
import replay_s05_integrated as integrated
import replay_signed_routes as signed
from replay_resolver_service import ROOT, require
from runtime_source import capture_runtime_source


MODES = ('iterative', 'tls', 'https')
SOURCES = (
    'tools/reference/replay_do_signature.py', 'tools/reference/replay_signed_routes.py',
    'tools/reference/replay_s05_integrated.py', 'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py', 'tools/reference/compare_resolver_clients.py',
    'tools/reference/policy_report_wire.py',
) + tuple('evidence/s05/resolver-' + name + '-' + kind + '.json'
          for name in ('iterative', 'validation') for kind in ('inputs', 'reference'))
base_authority, base_decode = signed.authority, signed.decode
results = []
active = None


@contextlib.contextmanager
def tracked_authority(mode, scenario, validating, **options):
    global active
    with base_authority(mode, scenario, validating, **options) as context:
        active = dict(mode=mode, scenario=scenario, validating=validating,
                      process=integrated.process_ids[-1], replies=[])
        results.append(active)
        yield context
        trace = dnssec.observations(context[1])
        active['peer'] = [{key: value for key, value in row.items()
                           if key not in ('request_hex', 'response_hex', 'connection')} for row in trace]
        active['encrypted_connections'] = (len({row['connection'] for row in trace})
                                           if mode != 'iterative' else None)


def decode(exchange, query, index, spec, **options):
    result = base_decode(exchange, query, index, spec, **options)
    _, _, extra = record_sections(exchange['response'])
    require(len(extra) == 1 and extra[0].kind == 41 and extra[0].ttl & 0x8000,
            'native signature reply lost response DO')
    active['replies'].append(dict(result, dnssec_ok=True))
    return result


def loopback_namespace(parent_netns):
    inner = os.readlink('/proc/self/ns/net')
    interfaces = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show'], text=True))
    routes = {
        'ipv4': json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show', 'table', 'all'],
                                                   text=True)),
        'ipv6': json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show', 'table', 'all'],
                                                   text=True)),
    }
    names = [row['ifname'] for row in interfaces]
    require(inner != parent_netns and names == ['lo'] and
            all(rows and all(row.get('dev') == 'lo' and row.get('dst') != 'default' and
                             row.get('gateway') is None for row in rows) for rows in routes.values()),
            'native DO capture requires a fresh loopback-only namespace')
    return dict(inner_namespace=inner, outer_namespace=parent_netns,
                interfaces=interfaces, routes=routes)


def capture(args):
    namespace = loopback_namespace(args.parent_netns)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dnssec.daemon = integrated.integrated_daemon
    signed.authority, signed.decode = tracked_authority, decode
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), args.parent_netns]
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        for mode in MODES:
            signed.compare_mode(mode)
    require(len(results) == len(set(integrated.process_ids)) == 18,
            'native DO process or authority control missing')
    record = dict(schema=1, case_ids=['S05-ITERATIVE-ORIGINAL-001', 'S05-FORWARD-002'],
                  source_commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer),
                  feature='tdns-resolver/fixture-roots', local_authority_controls=18,
                  plain_client_controls=18, network_namespace=namespace,
                  results=results, transcript=output.getvalue().splitlines())
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--parent-netns', required=True)
    parser.add_argument('--output', type=Path, required=True)
    capture(parser.parse_args())
