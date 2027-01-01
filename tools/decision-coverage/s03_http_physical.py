"""Capture the two validate_dns_size counter blocks without merging raw profiles."""

import argparse
import asyncio
import gzip
from importlib.metadata import version
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import s03_listener_socket as listener
import s03_http as http
import s03_physical_profile as physical
from compare_policy_lists import require


ROOT = listener.ROOT
KINDS = ('get-short', 'get-minimum', 'get-maximum', 'decoded-limit',
         'post-short', 'post-minimum', 'post-maximum', 'post-limit', 'declared-limit')
PROTOCOLS = ('h2', 'h3')
SCHEDULE = [(n, f'{proto}/{kind}', role) for n in range(2) for proto in PROTOCOLS
            for kind in KINDS for role in ('ordinary', 'instrumented')]
PEERS = {'h2': '4.3.0', 'aioquic': '1.3.0'}
# Keep the two physical copies tied to the exact optimized image.
# Their merged symbol cannot distinguish a streamed body from a header.
PHYSICAL_RECORDS = {
    '5f259ecb3f5ede5bb2aae4938e665497de2095fa350f3d9b7d21264924d7267b': (5347, 10785),
    'c2d2da797076c854e1cb32e70df62d8b8d5a3561ebca2128d9ef01e246f4b76d': (5347, 10785),
    '4da0716d0e5eee702850f793fd5c62a2978f7ad8441c65d5f644d674a57b9b71': (5319, 12013),
    '50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5': (5319, 11463),
    'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14': (5319, 13199),
    '307b98c2855cb493e269b6a67334d14b703f88d38794dbf2bc19e6de10f6716b': (5087, 10076),
    '4f59bcf2ecdbb539e688ad0b54cf33cd4590a0020c3069372ff5b2543ebc35a5': (5213, 6596),
    '8dfff0f0972b48ca1f8f0b6e87abcdd8f0751c22f9cd05231f82328702079d1b': (5087, 10076),
    '9761f3b2bba50e1574e967ffd3d64f0ae35635e2d66b84d149201fe943a49bb9': (5087, 10076),
    'ae9c8f213582bc3ad9dcc99f4c10e3fd0430eeb5015d23d6065eef368e482147': (5087, 10076),
    'b4661923c1abd4bc95f8f123510393096509c03c6a7fd73467e71952fff5e6ff': (5087, 10076),
    'ae904043342ddc3d00c36e7554c9d7ae01ab2ab3253613be6e6a92ec65481431': (5087, 10694),
    'dbcfacb4ba7878a056ba0ef8448e9a0b34dfa30fc1000e30d0d838a3c87af47c': (5087, 12255),
    '75a035d156e171fba6900646c35ace988a6ecf57b67ecbd80359e2cd1bf538e0': (5079, 12409),
    'bca7327ef23cc559139300790ac5afdd554676ec794ed524a12ebe276db68968': (5075, 12863),
    '708e4528f7d450af890b1feebe7b56a8dcda741d894a3aa6d33e2adbe4741636': (5079, 11451),
    '4e1300a7763cd3c56c54f9e07573f3652d7d2f3e6cd7fe11d3f1848a755cd18b': (5077, 10687),
    'afb559ec236031a827be24d0d927583eb343e6d10023e51476891b559e3b6198': (5074, 6367),
    'ee9f36213864a6193a4c3331824de75ff5a4f164e7f9a2c35fa6f6745721f246': (5074, 6367),
    '5abb069a9415d20e402558d5ae1a5c83046118bcc741dcd912945c50925d82d5': (5074, 7052),
    '397b740b4a2d9ca03c2127eea1f4f4a58449be4e91b42b486d13f81d7d1d14ca': (5074, 6371),
    'ba0e85f29d8ba12c41f7cf4a4736f2909f2c69a013cc52f34f84cee78517abb7': (4950, 6392),
    'ccc7547cde8479510d3dd93613aed7d47a75113501f56f0f9715e8783084694b': (4948, 11074),
    '091abda5a5f2707be0d19655af8b4f118391c86013bdce3862de5093411a054b': (4948, 11074),
    '4713edc290cf038934a28cb0a9f76447beac05905899cf52ddeab8ad778914a9': (4948, 11074),
    '17f471c5764060613e14bc0c88e0c4bcaeb47c85ab61c2d0e90110a5d38e8841': (4926, 7699),
    'd6369a68dc700501fc0e7d426886f764428ef96447bc265a22d2a6119a5d5a1e': (4926, 7706),
    'ba6de8aa75713eb7b08b6f6726394d1a215739b4935e94b258d4736fe121f294': (4926, 7706),
    'd9a9bc6ca2cd1b0b9077e59a4462b3e1091412f82f9fdbbf6138c88bdd6a50c4': (4937, 8907),
    '82353f22f09665cbae0f2f9e0697f0d1cd0c3d65fa2d7745ef076a89b824bf06': (4804, 10624),
    '63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c': (4800, 11908),
    '582ebd57c158ab51bbfe91ef5b940fc1ee8844e1f99e9f28af161301427c142e': (4804, 11186),
    'b8d7a14217985e72d5cefdeed9aadcc6a171dde37da1a55265abb417648c3fae': (4937, 10144),
    '05f4df737ba9c9f996afbb5dd18473a289791ab07666d24dc8905c79e3a86992': (4937, 10144),
    '27b73280a6e31d1c26c7f178e86de25ba395ef8f67283427b707d037e0e281c5': (5319, 14518),
}


def record_ids(binary_sha256):
    require(binary_sha256 in PHYSICAL_RECORDS, 'unregistered HTTP counter layout')
    return PHYSICAL_RECORDS[binary_sha256]


def bound_record_ids(disposition, symbol):
    function = disposition['functions'][symbol]
    records = tuple(row['physical_record'] for row in function['physical_counter_records'])
    require(len(records) == 2 and len(set(records)) == 2 and
            all(type(record) is int and record >= 0 for record in records),
            'HTTP physical copies are missing or ambiguous')
    return records


def pair_proposals(streamed, header):
    return [
        dict(record=header, branch=0, cases=['get-short', 'get-minimum']),
        dict(record=header, branch=1, cases=['get-maximum', 'decoded-limit']),
        dict(record=streamed, branch=0, cases=['post-short', 'post-minimum']),
    ]


def bindings():
    inventory, disposition, ordinary, *_ = listener.binding()
    name, = [name for name in disposition['functions'] if name.endswith('17validate_dns_size')]
    row = disposition['functions'][name]
    streamed, header = bound_record_ids(disposition, name)
    require([b['physical_record'] for b in row['physical_counter_records']] == [streamed, header] and
            [r['span'] for r in row['live_mapping']['regions'] if r['kind'] == 4] ==
            [[238, 8, 238, 25], [241, 8, 241, 22]], 'HTTP size mapping differs')
    tools = ('tools/decision-coverage/s03_http_physical.py', 'tools/reference/s03_physical_profile.py',
             'tools/decision-coverage/s03_listener_socket.py', 'tools/transport/multi_interface_udp.py',
             'tools/reference/s03_cohort.py', 'tools/reference/requirements-s03-capture.txt')
    metadata = dict(schema=1, case='S03-HTTP-PHYSICAL-001', symbol=name, peers=PEERS,
        build_source_commit=inventory['build']['source_commit'], mapping_sha256=listener.sha(listener.mapping.REPORT),
        sources={**http.inputs(ROOT), **{p: listener.sha(ROOT/p) for p in tools}},
        binary_sha256=dict(ordinary=ordinary['binary_sha256'], instrumented=inventory['build']['binary_sha256']),
        pairs=pair_proposals(streamed, header), open_blocks=[dict(record=streamed, branch=1, missing='true')],
        review='pending independent observer, mapping and source review', accepted_pair_credit=0)
    return metadata, disposition, inventory


def crosscheck(raw, llvm, symbol, copies, cfg, records):
    result = subprocess.run([llvm/'llvm-profdata', 'show', '--counts', '--function='+symbol, raw],
                            capture_output=True, check=True, text=True, timeout=30)
    expected = 'Counters:\n'
    for block in copies:
        entries, *rest = block['counters']
        expected += (f'  {symbol}:\n    Hash: {cfg}\n    Counters: 3\n'
                     f'    Function count: {entries}\n    Block counts: {rest}\n')
    require(not result.stderr and result.stdout.startswith(expected+'Instrumentation level: Front-end\n'
            f'Functions shown: 2\nTotal functions: {records}\n'), 'LLVM physical block cross-check differs')


def observe(folder, binary, case, role, raw):
    proto = case.split('/')[0]
    args = http.streams.command('native', 'doh2' if proto == 'h2' else 'h3', 'good', folder)
    authority = listener.sha(folder/'authority.json')
    child = subprocess.Popen([binary, *args], cwd=folder, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        require(listener.wire.line(child).startswith('admin listening on 127.0.0.1:') and
                listener.wire.line(child).endswith(' listening on 127.0.0.1:54053'), 'HTTP listener unavailable')
        identity = listener.wire.identity(child.pid)
        identity['binary_sha256'] = listener.sha(f'/proc/{child.pid}/exe')
        result = http.h2_exchange(case, folder) if proto == 'h2' else asyncio.run(http.h3_exchange(case, folder))
        require(result == http.expected(case), 'HTTP response differs from the frozen boundary fixture')
        child.terminate()
        out, err = child.communicate(timeout=6)
        require(not out and not err and child.returncode == 0 and
                authority == listener.sha(folder/'authority.json'), 'HTTP shutdown or authority state differs')
        require(raw.exists() == (role == 'instrumented'), 'HTTP profile role differs')
        return dict(process=identity, authority_sha256=authority, outcome=result, native_exit=child.returncode)
    finally:
        listener.wire.stop(child)


def collect(work, binaries, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(socket.if_nameindex() == [(1, 'lo')] and namespace != parent, 'private loopback namespace required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    metadata, disposition, inventory = bindings()
    llvm = listener.llvm_tools(inventory)
    require({k: version(k) for k in PEERS} == PEERS and
            {k: listener.sha(v) for k, v in binaries.items()} == metadata['binary_sha256'],
            'HTTP peer or binary identities differ')
    work.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                        '-keyout', folder/'key', '-out', folder/'cert'], check=True, capture_output=True)
        record = dict(**metadata, namespace=namespace, parent_namespace=parent,
                      certificate_sha256=listener.sha(folder/'cert'), observations=[])
        symbol = metadata['symbol']
        cfg = disposition['functions'][symbol]['live_mapping']['cfg']
        for repeat, case, role in SCHEDULE:
            stem = f'{repeat}-{case.replace("/", "-")}-{role}'
            raw = work/(stem+'.profraw')
            require(not raw.exists(), 'HTTP raw file reused')
            row = dict(repeat=repeat, case=case, role=role, **observe(folder, binaries[role], case, role, raw))
            require(row['process']['binary_sha256'] == metadata['binary_sha256'][role], 'HTTP executed image differs')
            if role == 'instrumented':
                data = raw.read_bytes()
                blocks = physical.read(data, disposition, binary=binaries['instrumented'])[symbol]
                crosscheck(raw, llvm, symbol, blocks, cfg, inventory['linked_totals']['profile_records'])
                archive = work/(stem+'.profraw.gz')
                archive.write_bytes(gzip.compress(data, compresslevel=5, mtime=0))
                require(gzip.decompress(archive.read_bytes()) == data, 'profile archive differs')
                row.update(blocks=blocks, raw_sha256=listener.sha(raw), archive_sha256=listener.sha(archive))
                raw.unlink()
            (work/(stem+'.json')).write_text(json.dumps(row, sort_keys=True)+'\n')
            record['observations'].append(row)
            (work/'report.json').write_text(json.dumps(record, indent=2)+'\n')
            print(stem, 'passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--instrumented', type=Path, required=True)
    parser.add_argument('--ordinary', type=Path, required=True)
    parser.add_argument('--parent-namespace')
    args = parser.parse_args()
    binaries = dict(instrumented=args.instrumented.resolve(), ordinary=args.ordinary.resolve())
    if args.parent_namespace:
        collect(args.work.resolve(), binaries, args.parent_namespace)
    else:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        str(Path(__file__).resolve()), *sys.argv[1:],
                        '--parent-namespace', os.readlink('/proc/self/ns/net')], check=True)
