"""S15-IO-001. Paired explicit DoQ misses and native full-cache churn on loopback."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import subprocess

from profile_forwarding_tls import percentile, read_ready, sha256
from socket_trial import batch, channel, daemon, target, usage


def doq_peer(stack, upstream, peer_binary, root, config, *peer_options):
    path = root / 'peer.json'
    path.write_text(json.dumps({'views': [{'clients': '127.0.0.1/32',
                                           'default': target(upstream)}]}))
    server = stack.enter_context(daemon(peer_binary, '--doq-listen', '127.0.0.1:0',
                                        '--tls-cert', root / 'cert.pem', '--tls-key',
                                        root / 'key.pem', '--resolver-config', path, *peer_options))
    host, port = read_ready(server, b'DoQ')
    endpoint = f'quic://localhost:{port} ({host}:{port})'
    config.write_text(json.dumps({
        'networkGroupMap': {'127.0.0.1/32': 'lab'},
        'forwarders': [{'name': 'peer', 'forwarderProtocol': 'Quic',
                        'dnssecValidation': False, 'forwarderAddresses': [endpoint]}],
        'groups': [{'name': 'lab', 'forwardings': [{'domains': ['*.forward.example.com'],
                                                   'forwarders': ['peer']}]}],
    }))
    flags = ['--forwarding-config', config, '--forwarding-ca', root / 'cert.pem']
    return flags, port


def sample(binary, peer_binary, scenario, root):
    with ExitStack() as stack:
        upstream = stack.enter_context(channel())
        config = root / 'profile.json'
        if scenario.startswith('doq'):
            flags, _ = doq_peer(stack, upstream, peer_binary, root, config)
            if scenario == 'doq-reuse':
                flags.append('--forwarder-doq-reuse')
        else:
            config.write_text(json.dumps({'views': [{'clients': '127.0.0.1/32',
                                                     'default': target(upstream)}],
                                          'limits': {'entries': 16}}))
            flags = ['--resolver-config', config]
        process = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0', *flags))
        listener = read_ready(process)
        client = stack.enter_context(channel())
        client.connect(listener)
        latency = []
        requests = 0
        # Fill the 16-entry native cache before the timed live-victim path.
        for first in range(1, 17, 4):
            batch(upstream, [client], first, ['cold'] * 4, 4)
        before = usage(process.pid)
        for first in range(17, 145, 4):
            row = batch(upstream, [client], first, ['cold'] * 4, 4)
            requests += row['upstream']
            latency.extend(row['latency_us'])
        after = usage(process.pid)
        return dict(scenario=scenario, binary_sha256=sha256(binary), peer_requests=requests,
                    rss_before_kib=before['rss_kib'], rss_after_kib=after['rss_kib'],
                    peak_kib=after['peak_kib'], p99_us=percentile(latency, .99), latency_us=latency)


def certificates(root):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
                    '-keyout', root / 'key.pem', '-out', root / 'cert.pem'], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    base, candidate = args.baseline.resolve(), args.candidate.resolve()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        certificates(root)
        for a, b in [(('doq-default', candidate), ('doq-reuse', candidate)),
                     (('cache-before', base), ('cache-after', candidate))]:
            for pair in ((a, b), (b, a), (a, b), (b, a)):
                for scenario, binary in pair:
                    print(json.dumps(sample(binary, candidate, scenario, root)), flush=True)


if __name__ == '__main__':
    main()
