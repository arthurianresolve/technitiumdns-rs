"""Repeat exact signed-negative and semantic-denial cases beside live authority."""

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys

from observe_s05_cache import sha
import replay_daemon_dnssec as dnssec
import replay_daemon_negative_proof as negative
import replay_s05_integrated as integrated
from replay_resolver_service import ROOT, require
from runtime_source import capture_runtime_source


SOURCES = (
    'tools/reference/replay_negative_integrated.py', 'tools/reference/replay_daemon_negative_proof.py',
    'tools/reference/replay_s05_integrated.py', 'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py', 'tools/reference/compare_resolver_negative_proof.py',
    'tools/reference/compare_resolver_negative_semantic.py', 'tools/reference/policy_report_wire.py',
    'tools/reference/compare_resolver_validation.py',
) + tuple('evidence/s05/resolver-' + name + '-' + kind + '.json'
          for name in ('negative-proof', 'negative-semantic') for kind in ('inputs', 'reference'))


def capture(args):
    inner = os.readlink('/proc/self/ns/net')
    interfaces = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show'], text=True))
    routes = {
        'ipv4': json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show', 'table', 'all'],
                                                   text=True)),
        'ipv6': json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show', 'table', 'all'],
                                                   text=True)),
    }
    names = [row['ifname'] for row in interfaces]
    require(inner != args.parent_netns and names == ['lo'] and
            all(rows and all(row.get('dev') == 'lo' and row.get('dst') != 'default' and
                             row.get('gateway') is None for row in rows) for rows in routes.values()),
            'signed-negative integration requires a fresh loopback-only namespace')
    namespace = dict(inner_namespace=inner, outer_namespace=args.parent_netns,
                     interfaces=interfaces, routes=routes)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dnssec.daemon = integrated.integrated_daemon
    sys.argv = [sys.argv[0], str(args.daemon), str(args.peer), args.parent_netns]
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        trials = negative.compare()
    require(len(integrated.process_ids) == len(set(integrated.process_ids)) == 6,
            'signed-negative integration process or authority control missing')
    record = dict(schema=1, case='S05-VALIDATION-002', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer),
                  feature='tdns-resolver/fixture-roots', processes=integrated.process_ids,
                  local_authority_controls=len(integrated.process_ids), network_namespace=namespace,
                  trials=trials,
                  results=output.getvalue().splitlines())
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--parent-netns', required=True)
    parser.add_argument('--output', type=Path, required=True)
    capture(parser.parse_args())
