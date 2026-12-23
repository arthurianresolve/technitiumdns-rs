"""Capture the frozen denial schedule using native IPv6 DoT and DoH/2 sockets."""

import ipv6_encrypted_zero_denial_case as case
from capture_encrypted_zero_denial import main


if __name__ == '__main__':
    main(case)
