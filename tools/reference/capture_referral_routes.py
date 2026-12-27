"""Q027. Repeat the pinned incomplete referral across native forwarding routes."""

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import ssl
import struct
from tempfile import TemporaryDirectory
import time

from capture_authority_handoff import LOCAL, encode, probe, running, zone
from compare_policy_lists import require
from replay_daemon_dnssec import certificates
from replay_native_stale_referral import native_peer_query, original, receive, wire_packets
from replay_resolver_service import channel, forwarding_zone, quiet, target
from replay_signed_ecs_overlap import Peer


class Referral(Peer, asyncio.DatagramProtocol):
    def __init__(self, spec):
        super().__init__(None)
        self.spec = spec
        packets = wire_packets(spec)
        fresh = wire_packets(dict(spec, old_address='192.0.2.9', prime_ttl=60))
        self.sequence = [packets['prime'], packets['referral'], fresh['prime']]

    def respond_to(self, wire, source):
        ident, = struct.unpack_from('!H', wire)
        require(source == LOCAL and wire == native_peer_query(self.spec, ident),
                f'referral peer question, source or DO differs: {source} {wire.hex()}')
        require(len(self.queries) < 3, 'extra referral lookup')
        packet = self.sequence[len(self.queries)](ident)
        self.queries.append(ident)
        return packet

    async def receive(self, wire, source, send_wire, transport):
        await send_wire(self.respond_to(wire, source))

    def datagram_received(self, wire, addr):
        try:
            self.transport.sendto(self.respond_to(wire, addr[0]), addr)
        except Exception as error:
            self.errors.append(str(error))


@asynccontextmanager
async def endpoint(peer, mode, root):
    if mode == 'udp':
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: peer, local_addr=(LOCAL, 0))
        peer.transport = transport
        try:
            yield transport.get_extra_info('socket')
        finally:
            transport.close()
        return
    context = None
    if mode in ('tls', 'https'):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
        if mode == 'https':
            context.set_alpn_protocols(['h2'])
    callback = peer.doh if mode == 'https' else peer.dot
    async with await asyncio.start_server(callback, LOCAL, 0, ssl=context) as server:
        yield server.sockets[0]


def trial(binary, peer, listener, profile, environment):
    mode, position, ttl, stale = profile
    spec = peer.spec
    route = dict(target(listener), mode=mode)
    if mode in ('tls', 'https'):
        route['tls_name'] = 'peer.lab.example.com'
    limits = dict(stale_secs=stale, stale_retry_secs=spec['expiry_reset_ttl'],
                  stale_wait_ms=spec['refresh_wait_ms'], client_ms=spec['client_timeout_ms'],
                  worker_ms=spec['forwarder_timeout_ms'])
    if ttl is not None:
        limits['stale_reply_ttl'] = ttl
    phases = []
    with channel() as fallback, channel() as client:
        view = dict(clients=LOCAL + '/32', default=target(fallback))
        zones = [zone(1, 41, 'local.example.net.')]
        if position == 'default':
            view['default'] = route
        elif position == 'conditional':
            view['rules'] = [dict(domains=[spec['zone']], target=route)]
        else:
            require(position == 'named', 'unknown forwarding position')
            view['forwarders'] = [dict(name='blue', target=route)]
            zones.append(forwarding_zone(spec['zone']))
        data = encode(dict(generation=1, zones=zones))
        with running(binary, [view], data=data, report=True, limits=limits,
                     environment=environment) as server:
            client.connect(server.addr)
            local = probe(server, LOCAL, 19799, '192.0.2.41', name='www.local.example.net.')
            origin = time.monotonic_ns()
            for index, phase in enumerate(('prime', 'referral', 'backoff', 'recovery', 'warm')):
                if phase == 'referral':
                    time.sleep(spec['prime_ttl'] + .1)
                if phase == 'recovery':
                    time.sleep(min(stale, spec['expiry_reset_ttl']) + .2)
                ident = spec['first_id'] + index
                wire = wire_packets(spec)['query'](ident)
                start = time.monotonic_ns() - origin
                client.send(wire)
                result, _, _ = receive(client, wire, spec, ident, time.monotonic())
                finish = time.monotonic_ns() - origin
                quiet(fallback)
                require(not peer.errors and len(peer.queries) == (1, 2, 2, 3, 3)[index],
                        f'{profile} {phase}: {len(peer.queries)} requests, {result}, {peer.errors}')
                phases.append(dict(phase=phase, reply=result, start_ns=start, finish_ns=finish,
                                   attempts=len(peer.queries), counters=server.snapshot()))
            shutdown = server.stop()
            quiet(fallback)
            quiet(client)
    return dict(process=server.identity, profile=list(profile), local=local,
                phases=phases, shutdown=shutdown)


async def capture(binary, profiles):
    spec, _ = original()
    with TemporaryDirectory() as work:
        root = Path(work)
        env = certificates(root)
        (root / 'cert.pem').write_text(ssl.DER_cert_to_PEM_cert((root / 'cert.der').read_bytes()))
        slots = asyncio.Semaphore(6)

        async def run(profile):
            peer = Referral(spec)
            async with slots, endpoint(peer, profile[0], root) as listener:
                row = await asyncio.to_thread(trial, binary, peer, listener, profile, env)
                require(not peer.errors and len(peer.queries) == 3, f'{profile}: {peer.errors}')
                return row

        return await asyncio.gather(*(run(p) for p in profiles))
