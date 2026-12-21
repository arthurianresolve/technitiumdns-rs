"""S05-STALE-002 / S05-FAILURE-001: let stale eligibility expire during refresh."""

import hashlib
import ipaddress
import json
from pathlib import Path
import select
import struct
import sys
import time

from compare_policy_lists import require
from compare_resolver_sharing import question
from policy_report_wire import record_sections, report_text
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, hold, quiet, release


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s05'


def expired_stale_failure(*, observe=False):
    spec = json.loads((EVIDENCE / 'resolver-expired-stale-failure-inputs.json').read_bytes())
    original = json.loads((EVIDENCE / 'resolver-expired-stale-failure-reference.json').read_bytes())
    reference = original['observation']['replies']
    name = spec['name']
    q = question(spec)
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, 0)
    quiet_secs = spec['quiet_window_ms'] / 1000

    processes = []
    replies = {}
    with channel() as peer, daemon(peer, processes=processes, stale_secs=spec['stale_window'],
                                   stale_wait_ms=spec['refresh_wait_ms'], failure_secs=spec['failure_ttl'],
                                   client_ms=spec['client_timeout_ms'],
                                   worker_ms=spec['forwarder_timeout_ms']) as (client, _):
        if observe:
            pid = processes[0].pid
            binary_sha = hashlib.sha256(Path(f'/proc/{pid}/exe').read_bytes()).hexdigest()

        def lookup(ident):
            client.send(struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + q + opt)

        def reply(ident, phase):
            expected = reference[phase]
            address = expected['answer']
            wire = client.recv(4096)
            require(wire.startswith(struct.pack('!6H', ident, 0x8180 | expected['rcode'], 1,
                                                int(address is not None), 0, 1) + q),
                    f'{phase}: client header or question changed')
            answers, _, options = record_sections(wire)
            require([(rr.owner, rr.kind, rr.dns_class, rr.ttl, rr.data) for rr in answers]
                    == ([(name, 1, 1, expected['ttl'], ipaddress.ip_address(address).packed)]
                        if address else []), f'{phase}: answer differs from reference')
            # Rust echoes the requested DO bit on this nonvalidating route.
            require([(rr.owner, rr.kind, rr.dns_class, rr.ttl) for rr in options]
                    == [('', 41, spec['udp_limit'], 0x8000)], f'{phase}: response OPT changed')
            _, diagnostics = report_text((), [(rr.kind, rr.ttl, rr.data) for rr in options])
            require([item['code'] for item in diagnostics] == expected['ede'],
                    f'{phase}: EDE differs from original: {diagnostics}')
            if address is None:
                detail = f"127.0.0.1:{peer.getsockname()[1]} returned RCODE=ServerFailure for {name}. A IN"
                require([item['text'] for item in diagnostics] == [detail, f"{name}. A IN"],
                        f'{phase}: cached failure text changed')
            replies[phase] = {
                'rcode': wire[3] & 15,
                'answer': str(ipaddress.ip_address(answers[0].data)) if answers else None,
                'ttl': answers[0].ttl if answers else None,
                'ede': [item['code'] for item in diagnostics],
            }
            return diagnostics

        ident = spec['first_id']
        lookup(ident)
        release(peer, hold(peer, name, dnssec_ok=True), spec['old_address'], spec['prime_ttl'])
        reply(ident, 'prime')
        time.sleep(spec['prime_ttl'] + 0.1)
        lookup(ident + 1)
        held = hold(peer, name, dnssec_ok=True)
        time.sleep(spec['stale_window'] + 0.1)
        release(peer, held, None, 0, kind='servfail')
        failed = reply(ident + 1, 'first')
        lookup(ident + 2)
        ready, _, _ = select.select([client, peer], [], [], 1)
        require(peer not in ready, 'repeat during failure backoff reached the peer')
        require(client in ready, 'cached failure timed out')
        require(reply(ident + 2, 'repeat') == failed, 'cached failure details changed')
        quiet(peer, quiet_secs)
        time.sleep(spec['failure_ttl'] + 0.1)
        lookup(ident + 3)
        release(peer, hold(peer, name, dnssec_ok=True), spec['new_address'], spec['refresh_ttl'])
        reply(ident + 3, 'recovered')
        lookup(ident + 4)
        reply(ident + 4, 'warm')
        quiet(peer, quiet_secs)
        peer_port = peer.getsockname()[1]
    if observe:
        return {'pid': pid, 'daemon_sha256': binary_sha, 'peer_port': peer_port, 'replies': replies}
    print('S05-FAILURE-001 expired stale refresh: matched failure reuse and fresh recovery')


if __name__ == '__main__':
    require_isolated_namespace()
    if sys.argv[2:] == ['--observe']:
        print(json.dumps(expired_stale_failure(observe=True)))
    else:
        expired_stale_failure()
