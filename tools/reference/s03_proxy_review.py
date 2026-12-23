"""Match PROXY condition occurrences to isolated daemon trials."""

from compare_policy_lists import require
import s03_proxy_cases as proxy
from s03_transport_trials import validate as validate_trials
from s03_proxy_fields import validate as validate_fields


def validate(root, base, extensions, report, reports, linked):
    # CLI validation rejects missing rules before any supplementary function runs.
    return validate_trials(root, base, extensions, report, reports, linked, proxy, 'PROXY', empty_extensions=('rule/none',))


def pairs(root, base, report, fields):
    validate_fields(root, fields)
    result = {}

    def add(target, operands, left, a, right, b, proof):
        keys = [f'{i}.0' for i in operands]
        symbols = {base['sites'][i]['occurrences'][0]['compiled_occurrence'] for i in operands}
        require(len(symbols) == 1 and len(a) == len(b) == len(keys), 'mixed PROXY decision')
        position = operands.index(target)
        require({a[position], b[position]} == {'F', 'T'}, 'PROXY target does not change')
        require(all(i == position or x == y or '-' in (x, y)
                    for i, (x, y) in enumerate(zip(a, b, strict=True))), 'PROXY non-target changes')
        for trial in report['trials']:
            for case, vector in ((left, a), (right, b)):
                for key, state in zip(keys, vector, strict=True):
                    require(trial[case]['extensions'].get(key) == [int(state == 'T'), int(state == 'F'), 1],
                            f'PROXY {case}/{key} trace differs')
        outcomes = [v == 'TTT' if operands == [71, 72, 73] else 'T' in v for v in (a, b)]
        require(outcomes[0] != outcomes[1], 'PROXY decision does not change')
        result[f'{target}.0'] = dict(cases=['S03-PROXY-' + c.upper().replace('/', '-') for c in (left, right)],
                                     operands=keys, traces=[a, b], decisions=outcomes,
                                     non_target_proof=proof)

    def single(index, left, right, proof):
        add(index, [index], left, 'F', right, 'T', proof)

    single(70, 'rule/cidr', 'tcp/v2', 'One trust rule. An IPv4 CIDR versus its single-host IP form.')
    add(72, [71, 72, 73], 'rule/wide-mapped', 'TF-', 'rule/mapped', 'TTT',
        'Both rules keep the same IPv4-mapped IPv6 address. Only the prefix length crosses 96 bits. '
        'The skipped to_ipv4_mapped result is a pure function of that unchanged address.')
    add(73, [71, 72, 73], 'rule/v6', 'TTF', 'rule/mapped', 'TTT',
        'Both IPv6 prefixes are 128 bits. Only the address changes from ordinary IPv6 to IPv4-mapped IPv6.')
    add(74, [74, 75], 'tcp/v2', 'FF', 'rule/unspecified', 'T-',
        'Both host rules are outside IPv4 multicast 224/4. Only 0.0.0.0 is unspecified.')
    add(75, [74, 75], 'tcp/v2', 'FF', 'rule/multicast', 'FT',
        'Both host rules are specified IPv4 addresses. Only 224.0.0.1 is multicast.')
    single(76, 'rule/limit', 'rule/many', '255 versus 256 valid trust rules. from_rules runs once in each process.')
    single(77, 'udp/v2', 'udp/untrusted', 'One datagram from 127.0.0.1. Only the trust rule changes to 127.0.0.2.')
    single(80, 'tcp/v2', 'tcp/v1', 'One complete PROXY header. Only v1 starts with the PROXY text signature.')
    add(81, [81, 82, 83], 'tcp/v1', 'FFF', 'tcp/v1-client', 'T--',
        'Same TCP4 family function, IPv4 destination and two ports. Only the client changes to IPv6. '
        'The independently probed five consumed fields end in the last port in both cases. '
        'Pinned Split::get_end has already set finished; its next returns None before any mutation. '
        'Thus the skipped destination predicate and extra-field predicate are fixed false.')
    add(82, [81, 82, 83], 'tcp/v1', 'FFF', 'tcp/v1-destination', 'FT-',
        'The TCP4 family function, IPv4 client and two ports stay fixed. Only the destination changes to IPv6. '
        'Both exact headers exhaust Split while returning their last port. The independent probe and pinned '
        'read-only finished path establish the skipped extra-field predicate as false.')
    add(83, [81, 82, 83], 'tcp/v1', 'FFF', 'tcp/v1-extra', 'FFT',
        'Both source and destination remain valid IPv4 addresses for TCP4. Only one extra field is appended.')
    for target, kind, vector, proof in (
        (84, 'signature', 'T--', 'Only the first signature byte changes. Command 0x21 and length 12 stay fixed.'),
        (85, 'command', 'FT-', 'Signature and length 12 stay fixed. Only command 0x21 changes to 0x22.'),
        (86, 'length', 'FFT', 'Signature and command 0x21 stay fixed. Only the declared length changes from 12 to 241.'),
    ):
        add(target, [84, 85, 86], 'tcp/v2', 'FFF', 'tcp/' + kind, vector, proof)
    single(87, 'tcp/v2', 'tcp/local', 'Same binary address bytes. Only command PROXY changes to LOCAL.')
    single(88, 'tcp/v2', 'tcp/protocol', 'TCP source parser expects protocol 1. Only the header nibble changes to 2.')
    add(89, [89, 90], 'tcp/v2', 'FF', 'tcp/unspecified', 'T-',
        'Both advertised IPv4 client addresses are outside multicast 224/4. Only 0.0.0.0 is unspecified.')
    add(90, [89, 90], 'tcp/v2', 'FF', 'tcp/multicast', 'FT',
        'Both advertised clients are specified addresses. Only 224.0.0.1 is multicast.')
    single(91, 'tcp/v2', 'tcp/tlv-short',
           'First TLV poll. Empty TLVs versus a two-byte tail, which fails the three-byte header check before another poll.')
    return result
