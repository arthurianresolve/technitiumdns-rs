"""Offline checks for pinned tdnsd outbound-source validation pairs."""

import hashlib
from pathlib import Path
import re

from compare_policy_lists import require


CASES = (
    ('ipv4-valid', '--outbound-v4', '127.0.0.1', True),
    ('ipv4-unspecified', '--outbound-v4', '0.0.0.0', False),
    ('ipv4-multicast', '--outbound-v4', '224.0.0.1', False),
    ('ipv4-broadcast', '--outbound-v4', '255.255.255.255', False),
    ('ipv6-valid', '--outbound-v6', '::1', True),
    ('ipv6-unspecified', '--outbound-v6', '::', False),
    ('ipv6-multicast', '--outbound-v6', 'ff02::1', False),
    ('ipv6-mapped', '--outbound-v6', '::ffff:192.0.2.1', False),
    ('ipv6-linklocal-zero', '--outbound-v6', 'fe80::1', False),
    ('ipv6-linklocal-scoped', '--outbound-v6', '[fe80::1%1]:0', True),
    ('ipv6-port', '--outbound-v6', '[::1]:53', False),
)
PAIRS = (
    ('ipv4-unspecified', '180:34', 'ipv4-valid', 'ipv4-unspecified'),
    ('ipv4-multicast', '180:57', 'ipv4-valid', 'ipv4-multicast'),
    ('ipv4-broadcast', '180:78', 'ipv4-valid', 'ipv4-broadcast'),
    ('ipv6-unspecified', '183:17', 'ipv6-valid', 'ipv6-unspecified'),
    ('ipv6-multicast', '184:24', 'ipv6-valid', 'ipv6-multicast'),
    ('ipv6-mapped', '185:24', 'ipv6-valid', 'ipv6-mapped'),
    ('ipv6-linklocal', '186:25', 'ipv6-valid', 'ipv6-linklocal-zero'),
    ('ipv6-scope', '186:55', 'ipv6-linklocal-scoped', 'ipv6-linklocal-zero'),
    ('ipv6-port', '187:24', 'ipv6-valid', 'ipv6-port'),
)
VALID_STDOUT = re.compile(
    r'admin listening on 127\.0\.0\.1:[0-9]+\nDNS listening on 127\.0\.0\.1:[0-9]+\n')
ERROR = 'tdnsd: invalid configured DNS source address\n'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def validate(root, report, scope_map, release, crate_tree):
    root = Path(root)
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-egress-source-pairs.v1'
            and report['crate_tree'] == crate_tree == release['crate_tree']
            and report['source_sha256'] == sha(root / 'crates/tdns-transport/src/egress.rs')
            and report['scope_map_sha256'] == sha(root / 'evidence/s03/release-scope-candidates-a7dd593.json')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_egress_sources.py')
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['unreachable_cli_condition']
            == 'egress.rs:188:24 flowinfo: CLI cannot construct nonzero IPv6 flowinfo'
            and report['review_status'] == 'pending independent review'
            and len(report['repetitions']) == 2,
            'S03 daemon egress source identity differs')
    locations = {f"{site['line']}:{site['column']}" for site in
                 scope_map['scopes']['S03-EGRESS']['sites']
                 if site['path'] == 'crates/tdns-transport/src/egress.rs'
                 and 180 <= site['line'] <= 188}
    require(len(locations) == 12, 'S03 daemon egress source scope differs')
    profiles = set()
    for trial in report['repetitions']:
        require(len(trial) == len(CASES), 'S03 daemon egress source case count differs')
        for (case, flag, value, valid), row in zip(CASES, trial, strict=True):
            profiles.add(row['profile_sha256'])
            stdout = row['stdout']
            stderr = row['stderr']
            require(row['case'] == f'S03-EGRESS-SOURCE-{case.upper()}'
                    and row['variant'] == case
                    and row['input'] == {'flag': flag, 'value': value}
                    and row['stdout_sha256'] == digest(stdout)
                    and row['stderr_sha256'] == digest(stderr)
                    and (row['exit_code'], row['application']) == (
                        (0, 'accepted and cleanly stopped') if valid else
                        (2, 'rejected invalid source'))
                    and ((VALID_STDOUT.fullmatch(stdout) is not None and stderr == '') if valid
                         else (stdout == '' and stderr == ERROR))
                    and set(row['sites']) == locations
                    and all(site['function_count'] <= 1
                            and site['true_count'] + site['false_count'] <= site['function_count']
                            for site in row['sites'].values())
                    and row['sites']['188:24']['true_count'] == 0,
                    'S03 daemon egress source application or site differs')
    require(len(profiles) == 22
            and [row['sites'] for row in report['repetitions'][0]]
            == [row['sites'] for row in report['repetitions'][1]],
            'S03 daemon egress source repeat differs')
    rows = {case: row for (case, _, _, _), row in zip(CASES, report['repetitions'][0], strict=True)}
    require(len(report['pairs']) == len(PAIRS), 'S03 daemon egress source pair count differs')
    for pair, (name, location, accepted, rejected) in zip(report['pairs'], PAIRS, strict=True):
        left, right = rows[accepted], rows[rejected]
        first, second = left['sites'][location], right['sites'][location]
        require(pair == {
            'id': f'S03-EGRESS-SOURCE.{name}.C1', 'location': location,
            'cases': [left['case'], right['case']],
            'compiled_occurrence': first['compiled_occurrence'],
            'method': 'masking pair; skipped later operands remain distinct',
            'verdict': 'eligible daemon release condition pair; independent review pending',
        } and first['compiled_occurrence'] == second['compiled_occurrence']
                and first['function_count'] == second['function_count'] == 1
                and (first['true_count'], first['false_count']) == (0, 1)
                and (second['true_count'], second['false_count']) == (1, 0),
                'S03 daemon egress source pair differs')
