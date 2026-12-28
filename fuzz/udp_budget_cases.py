"""Build the S03-UDP-002 socket oracles and fuzzer inputs without a DNS library."""

import argparse
from base64 import b64decode, b64encode
from pathlib import Path
from struct import pack, unpack_from

FIXTURES = Path(__file__).with_name("udp-budget.tsv")
DNSSEC_FIXTURES = Path(__file__).with_name("udp-response-budget-dnssec.tsv")
NAME = b"\x01a\x04test\0"
OWNER = b"\xc0\x0c"
FLAGS = 0x8580  # QR, AA, RD, RA
TC = 0x0200


def record(kind, data, ttl=60):
    return OWNER + pack("!HHIH", kind, 1, ttl, len(data)) + data


def option(code, data):
    return pack("!HH", code, len(data)) + data


def opt(cap, data=b""):
    return b"\0" + pack("!HHIH", 41, cap, 0, len(data)) + data


def packet(kind, answers=(), authority=(), extra=(), flags=FLAGS, name=NAME):
    header = pack("!6H", 0, flags, 1, len(answers), len(authority), len(extra))
    return header + name + pack("!HH", kind, 1) + b"".join((*answers, *authority, *extra))


def txt(size):
    chunks = []
    while size > 0:
        length = min(size - 1, 255)
        chunks.append(bytes([length]) + b"t" * length)
        size -= 1 + length
    return record(16, b"".join(chunks), 123)


def cases():
    # The UDP oracle is selected at construction, before either encoder runs.
    for offer, cap, limit in [(None, 1232, 512), (0, 1232, 512), (511, 1232, 512),
                              (512, 1232, 512), (900, 1232, 900), (1232, 1232, 1232),
                              (4096, 1232, 1232), (65535, 512, 512), (65535, 4096, 4096)]:
        extra = () if offer is None else (opt(cap),)
        minimal = packet(16, extra=extra, flags=FLAGS | TC)
        for size in (limit - 1, limit, limit + 1):
            full = packet(16, [txt(size - len(minimal) - 12)], extra=extra)
            assert len(full) == size
            yield f"txt-{offer}-{cap}-{size}", offer, cap, full, full if size <= limit else minimal

    # Only one removable record. Vary an opaque EDNS option to move each
    # intermediate form through 511, 512 and 513 without changing the RRsets.
    address = record(1, bytes([192, 0, 2, 1]), 17)
    errors = option(15, b"\0\x03old") + option(15, b"\0\x16new")
    for kind, data in [(15, b"\0\x01" + OWNER), (33, b"\0\x01\0\x02\x01\xbb" + NAME),
                       (64, b"\0\x01" + NAME), (65, b"\0\x01" + NAME)]:
        answer = record(kind, data, 37)
        base = len(packet(kind, [answer], extra=[opt(1232, option(65001, b""))]))
        minimal = packet(kind, extra=[opt(1232)], flags=FLAGS | TC)
        for stage, overhead in [("complete", len(address)), ("essential", 0),
                                ("ede", len(address) + len(errors)),
                                ("after-ede", len(address)), ("after-both", 0)]:
            for size in (511, 512, 513):
                other = option(65001, b"x" * (size - base - overhead))
                has_ede = stage in ("ede", "after-ede", "after-both")
                options = other + errors if has_ede else other
                full = packet(kind, [answer], extra=[address, opt(1232, options)])
                flags = FLAGS | TC if has_ede else FLAGS
                with_glue = packet(kind, [answer], extra=[address, opt(1232, other)], flags=flags)
                essential = packet(kind, [answer], extra=[opt(1232, other)], flags=flags)
                assert len(essential) + overhead == size
                if stage in ("complete", "ede") and size <= 512:
                    expected = full
                elif stage == "ede" or (stage == "after-ede" and size <= 512):
                    expected = with_glue
                elif stage in ("essential", "after-both") and size > 512:
                    expected = minimal
                else:
                    expected = essential
                yield f"service-{kind}-{stage}-{size}", 512, 1232, full, expected

    # Keep a negative response's SOA in the authority section. For the
    # positive variant require the RR following two compressed names as well.
    soa = record(6, b"\x02ns" + OWNER + b"\x04mail" + OWNER + pack("!5I", 7, 3600, 600, 86400, 60))
    for label, kind, answers, authority, flags in [
        ("soa-marker", 6, [soa, address], [], FLAGS),
        ("nxdomain", 1, [], [soa], FLAGS | 3),
        ("prior-tc", 1, [address], [soa], FLAGS | TC),
    ]:
        base = len(packet(kind, answers, authority, [opt(1232)]))
        for size in (511, 512, 513):
            ede = option(15, b"\0\x03" + b"d" * (size - base - 6))
            full = packet(kind, answers, authority, [opt(1232, ede)], flags)
            assert len(full) == size
            stripped = packet(kind, answers, authority, [opt(1232)], flags | TC)
            yield f"{label}-ede-{size}", 512, 1232, full, full if size <= 512 else stripped

    # A non-service query cannot discard additionals separately. No EDNS
    # means a minimal TC reply has no OPT, even with a large server cap.
    for size in (511, 512, 513):
        minimal = packet(1, flags=FLAGS | TC)
        full = packet(1, [address], [soa], [txt(size - len(minimal) - len(address) - len(soa) - 12)])
        assert len(full) == size
        yield f"ordinary-additional-{size}", None, 65535, full, full if size <= 512 else minimal

    # Encoding expands the last owner before replacing it with a pointer.
    # After removing glue the final A fits by its compressed length alone.
    long_name = b"\x20" + b"l" * 32 + b"\x04test\0"
    mx = record(15, b"\0\x01" + OWNER)
    base = len(packet(15, [mx], [address], name=long_name))
    for size in (511, 512, 513):
        authority = [txt(size - base - 12), address]
        full = packet(15, [mx], authority, [address], name=long_name)
        essential = packet(15, [mx], authority, name=long_name)
        assert len(essential) == size
        minimal = packet(15, flags=FLAGS | TC, name=long_name)
        yield f"compressed-retry-{size}", None, 1232, full, essential if size <= 512 else minimal

    # A two-member answer must not leave the first record behind at TC.
    # An oversized negative reply must also clear the whole authority.
    for size in (511, 512, 513):
        minimal = packet(16, flags=FLAGS | TC)
        first = txt(4)
        second = txt(size - len(minimal) - len(first) - 12)
        full = packet(16, [first, second])
        assert len(full) == size
        yield f"two-txt-{size}", None, 1232, full, full if size <= 512 else minimal

        minimal = packet(1, flags=FLAGS | TC | 3, extra=[opt(1232)])
        pad = option(65001, b"n" * (size - len(minimal) - len(soa) - 4))
        full = packet(1, authority=[soa], extra=[opt(1232, pad)], flags=FLAGS | 3)
        assert len(full) == size
        yield f"negative-authority-{size}", 512, 1232, full, full if size <= 512 else minimal

    # A single address still exercises the compressed owner on both sockets.
    wire = packet(1, [address])
    yield "compressed-a", None, 1232, wire, wire


def rows():
    names = set()
    for identifier, (name, offer, cap, full, udp) in enumerate(cases(), 1):
        assert name not in names and len(udp) <= (min(max(offer, 512), cap) if offer is not None else 512)
        names.add(name)
        prefix = pack("!BHH", offer is not None, offer or 0, cap)
        wire_id = pack("!H", identifier)
        seed = prefix + wire_id + full[2:]
        expected = "=" if udp == full else b64encode(wire_id + udp[2:]).decode()
        yield f"{name}\t{b64encode(seed).decode()}\t{expected}\n"


def budget_seeds():
    frozen = FIXTURES.read_text()
    if frozen != "".join(rows()):
        raise ValueError("UDP budget fixtures differ from the independent packet builder")
    for row in frozen.splitlines():
        name, seed, _ = row.split("\t")
        yield name, b64decode(seed, validate=True)


def udp_response_regression_seeds():
    """Return retained synthetic failures from earlier public-encoder fuzzing."""
    path = FIXTURES.with_name("udp-response-budget-regressions.tsv")
    names = set()
    rows = path.read_text().splitlines()
    if len(rows) != 3:
        raise ValueError("the retained UDP response regression set must contain three seeds")
    for row in rows:
        fields = row.split("\t")
        if len(fields) != 2:
            raise ValueError("invalid retained UDP response regression row")
        name, encoded = fields
        seed = b64decode(encoded, validate=True)
        if not name or name in names or len(seed) < 17:
            raise ValueError("duplicate or incomplete retained UDP response regression")
        names.add(name)
        prefix, wire = seed[:5], seed[5:]
        if prefix != pack("!BHH", 1, 512, 1232):
            raise ValueError(f"{name}: retained UDP response budget differs")
        questions, answers, authorities, additionals = unpack_from("!4H", wire, 4)
        if (questions, answers, authorities, additionals) != (1, 1, 0, 26):
            raise ValueError(f"{name}: retained service response shape differs")
        offset = 12
        while offset < len(wire) and wire[offset] != 0:
            length = wire[offset]
            if length > 63 or offset + length >= len(wire):
                raise ValueError(f"{name}: malformed question name")
            offset += length + 1
        if offset >= len(wire):
            raise ValueError(f"{name}: truncated question name")
        offset += 1
        if offset + 4 > len(wire):
            raise ValueError(f"{name}: truncated question")
        kind = int.from_bytes(wire[offset:offset + 2], "big")
        if kind not in (64, 65):
            raise ValueError(f"{name}: expected an SVCB or HTTPS question")
        yield name, seed


def udp_response_dnssec_seeds():
    """Return public synthetic DNSSEC wire replies for the UDP encoder."""
    root = FIXTURES.parents[1]
    expected = {
        "mldsa44-dnskey": "vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire",
        "mldsa44-signed-a": "vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire",
    }
    rows = DNSSEC_FIXTURES.read_text().splitlines()
    if len(rows) != len(expected):
        raise ValueError("the DNSSEC UDP regression set must contain two fixtures")
    seen = set()
    for row in rows:
        fields = row.split("\t")
        if len(fields) != 2:
            raise ValueError("invalid DNSSEC UDP regression row")
        name, relative_path = fields
        if expected.get(name) != relative_path or name in seen:
            raise ValueError(f"{name}: DNSSEC fixture identity differs")
        seen.add(name)
        wire = (root / relative_path).read_bytes()
        if len(wire) <= 1232 or len(wire) > 8192:
            raise ValueError(f"{name}: signed fixture size is outside the UDP replay bounds")
        if len(wire) < 17 or not int.from_bytes(wire[2:4], "big") & 0x8000:
            raise ValueError(f"{name}: fixture is not a DNS response")
        questions, answers = unpack_from("!2H", wire, 4)
        if questions != 1 or answers < 2:
            raise ValueError(f"{name}: signed response sections differ")
        offset = 12
        while offset < len(wire) and wire[offset] != 0:
            length = wire[offset]
            if length > 63 or offset + length >= len(wire):
                raise ValueError(f"{name}: malformed DNSSEC question name")
            offset += length + 1
        if offset + 5 > len(wire):
            raise ValueError(f"{name}: truncated DNSSEC question")
        offset += 1
        kind = int.from_bytes(wire[offset:offset + 2], "big")
        expected_kind = 48 if name.endswith("dnskey") else 1
        if kind != expected_kind:
            raise ValueError(f"{name}: DNSSEC question type differs")
        yield name, pack("!BHH", 1, 1232, 1232) + wire
    if seen != expected.keys():
        raise ValueError("the DNSSEC UDP regression set is incomplete")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace reviewed fixtures for inspection")
    if parser.parse_args().write:
        FIXTURES.write_text("".join(rows()))
    print(
        f"Verified {len(list(budget_seeds()))} S03-UDP-002 boundary cases and "
    f"{len(list(udp_response_regression_seeds()))} retained fuzzer regressions and "
    f"{len(list(udp_response_dnssec_seeds()))} signed DNSSEC seeds"
    )
