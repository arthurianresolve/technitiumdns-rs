"""Current S05 daemon exercises. The original service module is digest-pinned by ECS captures."""
from contextlib import contextmanager
from pathlib import Path
import sys

import replay_resolver_service as service
from replay_authority_forwarding import encrypted_forwarder, hold
from replay_expired_stale_failure import expired_stale_failure


@contextmanager
def recursive_observer():
    # Bind the S06 recursive peer observer only for these scenarios. Importing
    # this driver must leave source-bound historical replay helpers untouched.
    original = service.hold
    try:
        service.hold = hold
        yield
    finally:
        service.hold = original


def main():
    service.require(len(sys.argv) == 2, 'usage: replay_recursive_service.py path-to-tdnsd')
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    service.require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
                    'use a disposable Linux network namespace containing only lo')
    expired_stale_failure()
    with recursive_observer():
        service.admission()
        service.pressure()
        service.overlap()
        service.staggered()
        service.abandoned()
        service.sharing()
        service.disconnect()
        service.prefetch()
        service.views()
        service.attribution()
        service.stale()
        encrypted_forwarder(native=False)
        service.iterative()


if __name__ == '__main__':
    main()
