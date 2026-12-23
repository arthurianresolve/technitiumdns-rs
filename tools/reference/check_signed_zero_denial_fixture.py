"""Development-only independent checks and semantic rejection controls for signed denials."""

import time

import dns.rrset

from signed_zero_denial_case import load_spec
from signed_zero_denial_fixture import generate, validate_denial


def main():
    spec = load_spec()
    rejected = 0
    for kind in spec['denials']:
        _, _, _, proof = generate(spec, kind, int(time.time()))
        changes = [
            (dns.rrset.from_text(spec['zone'], 0, 'IN', 'SOA',
                                 'ns.lab.example.com. hostmaster.lab.example.com. 1 60 60 600 1'),
             proof[1], proof[2], proof[3]),
            (proof[0], proof[1], dns.rrset.from_text(proof[2].name, 0, 'IN', 'NSEC',
                                                   'later.example.com. A RRSIG NSEC'), proof[3]),
            (proof[0], proof[1], dns.rrset.from_text('unrelated.example.com.', 0, 'IN', 'NSEC',
                                                   'zz.lab.example.com. TXT RRSIG NSEC'), proof[3]),
        ]
        if kind == 'nodata':
            changes.append((proof[0], proof[1], dns.rrset.from_text(proof[2].name, 0, 'IN', 'NSEC',
                                                                  'zz.lab.example.com. A TXT RRSIG NSEC'), proof[3]))
        for changed in changes:
            try:
                validate_denial(spec, kind, changed)
            except ValueError:
                rejected += 1
            else:
                raise ValueError('signed zero-denial fixture accepted a contradictory proof')
    print('Two independently checked signed fixtures; ' + str(rejected) + ' semantic controls rejected.')


if __name__ == '__main__':
    main()
