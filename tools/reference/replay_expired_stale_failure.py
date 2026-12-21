"""S05-STALE-002 / S05-FAILURE-001: let stale eligibility expire during refresh."""

import select
import struct
import time

from compare_policy_lists import require
from compare_resolver_sharing import question
from policy_report_wire import record_sections, report_text
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, hold, quiet, release


NAME = 'expires-during-refresh.lab.example.com'


def lookup(client, ident):
    # DO=1 selects the exact complete cache entry for this nonvalidating route.
    query = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
             + question({'name': NAME}) + struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0))
    client.send(query)


def reply(client, ident, rcode):
    wire = client.recv(4096)
    ident_out, flags = struct.unpack_from('!HH', wire)
    answers, _, options = record_sections(wire)
    require(ident_out == ident and flags & 15 == rcode, 'client ID or RCODE differs')
    _, diagnostics = report_text((), [(opt.kind, opt.ttl, opt.data) for opt in options])
    return [rr.data for rr in answers], [item['code'] for item in diagnostics]


def expired_stale_failure():
    with channel() as peer, daemon(peer, stale_secs=1, stale_wait_ms=2000,
                                   failure_secs=2, client_ms=2800, worker_ms=3000) as (client, _):
        lookup(client, 1)
        release(peer, hold(peer, NAME, dnssec_ok=True), '192.0.2.1', 1)
        require(reply(client, 1, 0) == ([bytes([192, 0, 2, 1])], [33]), 'prime differs')
        time.sleep(1.1)
        lookup(client, 2)
        held = hold(peer, NAME, dnssec_ok=True)
        time.sleep(1.1)
        release(peer, held, None, 0, kind='servfail')
        failed = reply(client, 2, 2)
        require(failed == ([], [22, 13]), f'late failure differs: {failed}')
        lookup(client, 3)
        ready, _, _ = select.select([client, peer], [], [], 1)
        require(peer not in ready, 'repeat during failure backoff reached the peer')
        require(client in ready, 'cached failure timed out')
        require(reply(client, 3, 2) == failed, 'cached failure differs')
        quiet(peer)
        time.sleep(2.1)
        lookup(client, 4)
        release(peer, hold(peer, NAME, dnssec_ok=True), '192.0.2.9', 60)
        require(reply(client, 4, 0) == ([bytes([192, 0, 2, 9])], [33]), 'recovery differs')
        lookup(client, 5)
        require(reply(client, 5, 0) == ([bytes([192, 0, 2, 9])], [33]), 'warm recovery differs')
        quiet(peer)
        print('S05-FAILURE-001 expired stale refresh: cached SERVFAIL and fresh recovery passed')


if __name__ == '__main__':
    require_isolated_namespace()
    expired_stale_failure()
