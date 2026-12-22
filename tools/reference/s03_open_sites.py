"""Source constraints and missing observations in the pinned S03 occurrence map.

Keys are zero-based site indices. Each open compiled instance retains its own
evidence gap. These notes confer neither coverage nor an exclusion.
"""

OBLIGATIONS = (
    ((3, 4, 5, 6, 7), 'Unconfigured::lookup returns None. The default lookup_route maps it to Miss. '
                       'Local answers and referrals reach only the native dispatcher.'),
    ((12,), 'The dispatcher requires a mismatched answer at encode. Bad upstream echoes already fail in the resolver.'),
    ((14, 17), 'DoT and DoH routes construct Stream trust. The opposite pattern needs a mismatched trust variant.'),
    ((15, 16, 18, 19, 20, 39, 41, 43, 62, 65, 89, 90, 91),
     'The upstream matrix reaches a different compiled copy. Establish a caller for this exact symbol.'),
    ((23,), 'A failed handshake yields no TLS stream. The skipped ALPN test has no fixed negotiated value.'),
    ((26, 49), 'Hold all stream tasks live and attribute the next admission independently of transport stream limits.'),
    ((27,), 'A failed response submission provides no stream for the timed write. The skipped result is unproven.'),
    ((29, 32), 'Observe HTTP/3 setup or request resolution fail before dispatch in the named handler.'),
    ((30, 46, 127, 128), 'Successful tasks do not exercise join failures. Separate cancellation from panic and shutdown.'),
    ((31, 48), 'A peer address change must reach the request guard on an established QUIC connection.'),
    ((34,), 'The chunk predicate is short-circuited for POST. A URI request must deliver a nonempty data chunk.'),
    ((37, 57), 'Observe a timed or failed stream write after a valid DNS response. Peer cancellation may win first.'),
    ((38, 59, 95), 'The release caller must enter with an expired deadline. Harness counters cannot identify this symbol.'),
    ((40, 63), 'Hold a checked-out connection through the age boundary while preserving an accepted response.'),
    ((42, 64), 'Populate sixteen distinct idle keys and attribute eviction on release of the next lease.'),
    ((44, 45, 66, 67), 'Observe reaper wakeup with retained and expired entries and after the last pool owner drops.'),
    ((54,), 'The daemon bounds request timeout to 100–60000 ms. The error requires Instant::checked_add overflow.'),
    ((56,), 'DoQ admits only a zero DNS ID. A reply with a different ID would also fail dispatcher correlation.'),
    ((60,), 'On a cache miss the entry does not exist. Its lifetime and socket quietness cannot be fixed across cases.'),
    ((61,), 'A stale entry must survive until checkout. Quietness of a skipped live socket check is unproven.'),
    ((71, 72), 'The forwarding parser builds protocol-specific trust. These errors require the other protocol’s trust.'),
    ((86,), 'Both CLI IPv6 forms construct zero flow information. No flowinfo override is exposed.'),
    ((92, 93, 94), 'A missing DoT ALPN is accepted. An unoffered selection can fail TLS before the rejection guard.'),
    ((96, 106), 'IPv4 has no IPv6 binding. The skipped mapped-address test cannot be held fixed on that path.'),
    ((99,), 'Invalid data retries the receive. A different socket error must reach this guard and propagate.'),
    ((104, 105, 120), 'A missing reply has no length. The successful DNS encoder emits at least a complete header.'),
    ((108, 112), 'Exercise a local-address or TCP_NODELAY failure on an already accepted socket.'),
    ((110, 111), 'A pending task must complete during the yield between a failed admission and its retry.'),
    ((113,), 'Plain TCP, DoT and DoH2 construct Some unconditionally. Only the PROXY closure tests immediate trust.'),
    ((114,), 'Descriptor exhaustion is temporary. A non-retryable accept error must reach the same listener.'),
    ((122,), 'The writer must return Ok(0) on nonempty slices. A socket write error takes the earlier error exit.'),
    ((123,), 'Saturate global capacity while proving the skipped per-peer occupancy independently.'),
    ((125,), 'Tasks::start registers the peer before spawning. A missing entry requires inconsistent task accounting.'),
    ((129,), 'Observe endpoint acceptance return None before the separate shutdown branch wins.'),
    ((139,), 'UDP sends are atomic on the measured Linux path. An error exits before the short-send comparison.'),
    ((142,), 'Wildcard binding still gives a concrete packet destination. Missing packet information exits earlier.'),
    ((145,), 'The wildcard reply must reach a send retry and a non-retryable send error in separate cases.'),
    ((146,), 'A signed message must reach encode_exact without earlier rejection or signature removal.'),
    ((147, 149), 'Require a capped encoding that loses only the question or only authority records respectively.'),
    ((151, 152), 'The daemon supplies a valid UDP cap and checks answer correlation before calling the UDP encoder.'),
    ((154, 155), 'An oversized reply must retain EDE. After a successful EDE lookup the same EDNS value is cloned.'),
    ((158,), 'A private type must survive earlier response processing and reach the public record check.'),
)

BY_SITE = {index: text for indices, text in OBLIGATIONS for index in indices}
