"""One public A control and three private RR types at the daemon reply boundary."""

from hashlib import sha256
from s03_stimuli import question, inputs as matrix_inputs


TYPES = {'public': 1, 'aname': 65280, 'forwarder': 65281, 'application': 65282}
CASES = tuple(TYPES)


def inputs(root):
    paths = ('tools/decision-coverage/s03_public.py', 'tools/reference/s03_public_cases.py')
    return {**matrix_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def response(case):
    # Only the RR type changes. The private payload is opaque and must never
    # be copied to the public wire, irrespective of how a plugin parses it.
    return (bytes.fromhex('530181800001000100000000') + question('plain')[12:] + b'\xc0\x0c'
            + TYPES[case].to_bytes(2, 'big') + bytes.fromhex('00010000003c0004c0000235'))


def expected(case):
    public = ('530181800001000100000000076578616d706c6504746573740000010001'
              'c00c000100010000003c0004c0000235')
    return dict(peer_questions=[question('plain').hex()], peer_reply=response(case).hex(),
                client_replies=[public] if case == 'public' else [])
