"""Q043 direct signed-cache observation on a disposable daemon build."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from observe_cache import instrument, POOL, MARKER
from policy_report_wire import record_sections
from replay_daemon_dnssec import wait_file
from replay_native_ecs_zero_denial import parse_options
from replay_resolver_service import channel, daemon


def install():
    instrument()
    with POOL.with_name('reply.rs').open('a') as reply:
        reply.write("\nimpl Answer { pub(super) fn observed_secure(&self) -> bool { self.secure } }\n")
    text = POOL.read_text()
    for field, insert in [
        ('"source": key.client_source,', '"unchecked": key.unchecked,'),
        ('"validating": answer.validating,',
         '"diagnostic": answer.diagnostic.is_some(), "secure": answer.observed_secure(),'),
    ]:
        require(text.count(field) == 1, 'observer layout changed')
        text = text.replace(field, field + ' ' + insert)
    POOL.write_text(text)


def replay():
    base = Path('evidence/s05')
    reference = json.loads((base / 'resolver-validation-ecs-reference.json').read_bytes())
    stock = json.loads((base / 'resolver-validation-ecs-native-candidate-a.json').read_bytes())
    for original, candidate in zip(reference['trials'], stock['trials'], strict=True):
        name = original['scenario']
        require(candidate['scenario'] == name, 'signed scenario mismatch')
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / 'peer'
            cmd = [sys.argv[2], sys.argv[3], '--daemon-peer', 'validation', name, tmp]
            with trace.open('wb') as out, subprocess.Popen(cmd, stdout=out) as peer:
                try:
                    key = Path(tmp) / 'key'
                    wait_file(key, peer)
                    route = dict(mode='udp', address='127.0.0.12:8854', source='127.0.0.22',
                                 validate=True, ecs=True, fixture_key=list(key.read_bytes()))
                    views = [dict(clients='127.0.0.0/8', default=route)]
                    with daemon(None, views=views, max_ecs_v4=24) as (_, listener), channel('127.0.0.31') as client:
                        client.connect(listener)
                        for request, expected in zip(original['replies'], candidate['replies'], strict=True):
                            client.send(bytes.fromhex(request['query_hex']))
                            packet = client.recv(4096)
                            ident, flags = struct.unpack_from('!HH', packet)
                            answers, authority, _ = record_sections(packet)
                            edns = parse_options(packet)
                            time.sleep(0.05)
                            require(ident == expected['id'] and flags & 15 == expected['rcode']
                                    and bool(flags & 32) == expected['ad'] and bool(flags & 16) == expected['cd']
                                    and edns['do'] and edns['ecs'] == expected['reply_ecs']
                                    and edns['ede'] == expected['ede'] and not authority
                                    and [r.kind for r in answers] == expected['answers']
                                    and len(trace.read_text().splitlines()) == expected['peer_queries'],
                                    f"instrumented client differs {name} {expected['phase']} {edns}")
                finally:
                    peer.terminate()
                    peer.wait(timeout=4)


def check(path):
    rows = [json.loads(line[len(MARKER):]) for line in Path(path).read_text().splitlines()
            if line.startswith(MARKER)]
    require(len(rows) == 6, 'expected three publications per signed scenario')
    for index, row in enumerate(rows):
        checked = index % 3 == 2
        diagnostic = index == 5
        networks = ['198.51.100.0/24']
        if index % 3 == 1:
            networks.append('198.51.101.0/24')
        require(row['name'].rstrip('.') == 'lab.example.com' and row['unchecked'] == (not checked)
                and row['source'] == 32 and row['outbound'] == 24 and row['exact']
                and not row['flight'] and not row['failure']
                and [entry['network'] for entry in row['entries']] == networks,
                f'signed cache key differs {row}')
        for entry in row['entries']:
            require(entry['validating'] and entry['fresh'] and not entry['retry']
                    and entry['diagnostic'] == diagnostic and entry['secure'] == (checked and not diagnostic)
                    and entry['ttl'] == (5 if diagnostic else 60)
                    and entry['stale_until_secs'] == entry['ttl'], f'signed cache entry differs {row}')
    print('signed publications', json.dumps(rows, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1] == '--install':
        install()
    elif sys.argv[1] == '--check':
        check(sys.argv[2])
    else:
        replay()
