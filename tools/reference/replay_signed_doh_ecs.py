"""Compare S05-ECS-001 over HTTP/2 with fresh peers and explicit IPv4 or IPv6 ECS."""

import cryptography
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from compare_resolver_validation import same_record
from compare_resolver_validation_ecs import (
    Ed25519PublicKey, opt, question_wire, signature_metadata, verify_leaf_signature,
)
from policy_report_wire import record_sections, report_text
from replay_daemon_dnssec import certificates, observations, wait_file
from replay_native_ecs_private import parse_ecs_option
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import ROOT, daemon
from runtime_source import capture_runtime_source
from signed_doh_ecs_record import HOST, V6_SOURCE, fixtures, sha


URL = f'https://{HOST}:8854/dns-query'


def direct_answer(root, spec, kind):
    """Read the same fixture's key and signed A after the six measured exchanges."""
    question = question_wire(spec['name'], kind)
    wire = (struct.pack('!6H', 0, 0x0100, 1, 0, 0, 1) + question
            + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, 0))
    reply = subprocess.run(
        ['curl', '--disable', '--silent', '--show-error', '--fail', '--max-time', '4',
         '--http2', '--noproxy', '*', '--resolve', f"{HOST}:8854:{spec['peer'].rsplit(':', 1)[0]}",
         '--cacert', str(root / 'ca.crt'), '-H', 'Content-Type: application/dns-message',
         '-H', 'Accept: application/dns-message', '--data-binary', '@-', URL],
        input=wire, stdout=subprocess.PIPE, check=True).stdout
    require(reply[12:12 + len(question)] == question and
            struct.unpack_from('!6H', reply)[:5] == (0, 0x8180, 1, 2, 0),
            'direct peer answer does not match the query')
    answers, _, _ = record_sections(reply)
    require([r.kind for r in answers] == [kind, 46] and
            all(r.owner == spec['name'] and r.dns_class == 1 for r in answers),
            'direct peer returned another RRset')
    return answers


def client_result(row, baseline, spec, public, signature, valid):
    wire = bytes.fromhex(row['response_hex'])
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H', wire)
    question = question_wire(spec['name'])
    answers, authority, extra = record_sections(wire)
    require(ident == baseline['id'] and flags & 0xFFC0 == 0x8180 and qd == ar == 1
            and ns == 0 and not authority and an == len(answers) and len(extra) == 1
            and wire[12:12 + len(question)] == question, 'client reply header or question differs')
    options = opt(extra[0], udp_size=spec['udp_limit'], do=True)
    require(all(code in (8, 15) for code, _ in options), 'unexpected client option')
    subnet = parse_ecs_option(extra[0].data)
    require(subnet is not None and subnet.pop('family') == (2 if spec.get('ecs_family') == 6 else 1),
            'client ECS family differs')
    _, ede = report_text((), [(41, extra[0].ttl, extra[0].data)])
    value = dict(id=ident, phase=row['phase'], cd=bool(flags & 16), ad=bool(flags & 32),
                 rcode=flags & 15, answers=[r.kind for r in answers], reply_ecs=subnet,
                 addresses=[str(ipaddress.IPv4Address(r.data)) for r in answers if r.kind == 1],
                 signatures=[signature_metadata(r._replace(ttl=60)) for r in answers if r.kind == 46],
                 ede=ede, peer_queries=row['peer_queries'])
    if 'cache_lookup' in baseline:
        value['cache_lookup'] = row['cache_lookup']
    require(same_record(value, {k: baseline[k] for k in value}),
            f"{row['phase']} client outcome differs from the UDP fixture: {value}")
    if answers:
        require(all(r.owner == spec['name'] and r.dns_class == 1 and 0 < r.ttl <= 60 for r in answers)
                and answers[1].data == signature.data, 'client signature or TTL differs from fixture')
        verify_leaf_signature(*(r._replace(ttl=60) for r in answers), public, valid)
    return value


def trial(implementation, index, spec, original, candidate, runner, peer_binary, outer, transport_family):
    scenario = spec['trials'][index]['scenario']
    expected = (original if implementation == 'original' else candidate)['trials'][index]
    require(expected['scenario'] == scenario, 'unexpected DNSSEC scenario')
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        env = certificates(root)
        peer_ip = spec['peer'].rsplit(':', 1)[0]
        mode = 'https6' if transport_family == 6 else 'https'
        cmd = [peer_binary, outer, '--daemon-peer', mode, scenario, root]
        with (root / 'trace').open('wb') as trace, subprocess.Popen(cmd, stdout=trace) as peer:
            try:
                wait_file(root / 'key', peer)
                require(sha(Path(f'/proc/{peer.pid}/exe')) == sha(Path(peer_binary)),
                        'running peer executable differs')
                if implementation == 'original':
                    binary = shutil.copytree(runner, root / 'bin')
                    shutil.copyfile(root / 'root-anchors.xml', binary / 'root-anchors.xml')
                    inputs = root / 'inputs.json'
                    inputs.write_text(json.dumps(dict(spec, transport='https', peer=f'{URL} ({peer_ip})')))
                    config = root / 'config'
                    config.mkdir()
                    args = [ROOT / '.reference/dotnet/dotnet', binary / 'ResolverValidation.dll',
                            outer, ROOT / 'evidence/s00/review-2026-12-15/reproduction.json',
                            ROOT / 'evidence/s04/core-wire-reference.json', inputs, str(index),
                            config, root / 'trace']
                    with subprocess.Popen(args, env=dict(env, NO_PROXY='*'), stdout=subprocess.PIPE) as proc:
                        try:
                            output = proc.communicate(timeout=20)[0]
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                        require(proc.returncode == 0, 'reference runner failed')
                    header, *rows = [json.loads(line) for line in output.splitlines()]
                    require(header['process'] == proc.pid and header['scenario'] == scenario and header['validation'] is True
                            and header['assemblies'] == original['provenance']['assemblies'],
                            'reference process or loaded assemblies differ')
                    pid = header['process']
                else:
                    route = dict(mode='https', address=spec['peer'], tls_name=HOST, validate=True,
                                 ecs=True, source=V6_SOURCE if transport_family == 6 else '127.0.0.22',
                                 fixture_key=list((root / 'key').read_bytes()))
                    processes, rows = [], []
                    with daemon(None, views=[dict(clients='127.0.0.0/8', default=route)],
                                processes=processes, environment=env,
                                **{f"max_ecs_v{spec.get('ecs_family', 4)}": spec['max_source']}) as (client, _):
                        pid = processes[0].pid
                        require(sha(Path(f'/proc/{pid}/exe')) == sha(Path(sys.argv[1])),
                                'running daemon executable differs')
                        for query in original['trials'][index]['replies']:
                            client.send(bytes.fromhex(query['query_hex']))
                            reply = client.recv(4096)
                            time.sleep(spec['observation_ms'] / 1000)
                            rows.append(dict(phase=query['phase'], query_hex=query['query_hex'],
                                             response_hex=reply.hex(), peer_queries=len(observations(root))))
                events = observations(root)
                for event, baseline in zip(events, expected['peer'], strict=True):
                    require(all(event[k] == baseline[k] for k in (
                        'type', 'source', 'cd', 'do', 'ecs_request', 'ecs_response'))
                        and event['transport'] == 'doh2' and event['alpn'] == 'h2'
                        and event['listener'] == spec['peer'] and event['sni'] == HOST,
                        f'encrypted peer observation differs: {event}')
                dnskey, _ = direct_answer(root, spec, 48)
                require(len(dnskey.data) == 36 and dnskey.data[:4] == b'\x01\x01\x03\x0f',
                        'unexpected fixture DNSKEY')
                public = Ed25519PublicKey.from_public_bytes(dnskey.data[4:])
                answer, sig = direct_answer(root, spec, 1)
                valid = scenario == 'signed_ecs'
                verify_leaf_signature(answer, sig, public, valid)
                require([e['type'] for e in observations(root)[len(events):]] == [48, 1],
                        'unexpected peer work during direct signature verification')
                replies = []
                for row, baseline, query in zip(rows, expected['replies'], original['trials'][index]['replies'], strict=True):
                    require(row['query_hex'] == query['query_hex'], 'client query differs from original')
                    replies.append(client_result(row, baseline, spec, public, sig, valid))
                return dict(implementation=implementation, scenario=scenario, pid=pid, peer_pid=peer.pid,
                            anchor_sha256=sha(root / 'key'), replies=replies,
                            peer=[{k: e[k] for k in ('transport', 'alpn', 'sni', 'source', 'listener',
                                                    'type', 'do', 'cd', 'ecs_request', 'ecs_response')}
                                  for e in events])
            finally:
                peer.terminate()
                peer.wait(timeout=4)


def main():
    require_isolated_namespace()
    require(len(sys.argv) in (5, 6, 7), 'expected DAEMON PEER RUNNER_DIR OUTER_NAMESPACE [ECS_FAMILY [TRANSPORT_FAMILY]]')
    daemon_path, peer_path, runner_path, outer = sys.argv[1:5]
    family = int(sys.argv[5]) if len(sys.argv) >= 6 else 4
    require(cryptography.__version__ == '43.0.0', 'expected cryptography 43.0.0')
    transport_family = int(sys.argv[6]) if len(sys.argv) == 7 else 4
    spec, original, candidate, inputs = fixtures(family, transport_family)
    if transport_family == 6:
        subprocess.run(['ip', '-6', 'addr', 'add', V6_SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runs = [trial(impl, index, spec, original, candidate, Path(runner_path), peer_path, outer, transport_family)
            for impl in ('original', 'rust') for index in range(len(spec['trials']))]
    print(json.dumps(dict(ecs_family=family, transport_family=transport_family, case=spec['case'], source_commit=commit,
                          runtime_source=capture_runtime_source(ROOT, commit),
                          namespace=os.readlink('/proc/self/ns/net'), crypto_version=cryptography.__version__,
                          source_trees={path: subprocess.check_output(
                              ['git', 'rev-parse', f'{commit}:{path}'], cwd=ROOT, text=True).strip()
                              for path in ('tools/reference', 'tools/resolver-spike')},
                          binary_sha256=dict(daemon=sha(Path(daemon_path)), peer=sha(Path(peer_path)),
                                             runner=sha(Path(runner_path) / 'ResolverValidation.dll')),
                          fixture_sha256={p.name: sha(p) for p in inputs}, runs=runs)))


if __name__ == '__main__':
    main()
