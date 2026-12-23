#!/usr/bin/env python3
"""Write reviewed synthetic DNS packets for the isolated datagram fuzzer."""

import argparse
from pathlib import Path
import struct


SEEDS = {
    # One A question for example.com.
    "a-query": "123401000001000000000000076578616d706c6503636f6d0000010001",
    # The same question with EDNS and 198.51.100.0/24 ECS.
    "ecs-query": (
        "123401000001000000000001076578616d706c6503636f6d0000010001"
        "00002904d000000000000b0008000700011800c63364"
    ),
    # One A response whose answer owner compresses to the question name.
    "compressed-a-response": (
        "123481800001000100000000076578616d706c6503636f6d0000010001"
        "c00c000100010000003c0004c0000201"
    ),
    # A private ANAME answer with an uncompressed target.example. RDATA name.
    "private-aname-response": (
        "123481800001000100000000076578616d706c6503636f6d0000010001"
        "c00cff0000010000003c001006746172676574076578616d706c6500"
    ),
}


def budget_seeds():
    def record(kind, data, owner=b"\xc0\x0c"):
        return owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data

    def reply(kind, answers, additional=(), authority=()):
        return (struct.pack("!6H", 0x1234, 0x8180, 1, len(answers), len(authority), len(additional))
                + b"\x07example\x03com\0" + struct.pack("!HH", kind, 1)
                + b"".join((*answers, *authority, *additional)))

    def seed(wire, offered=1232, cap=1232):
        return struct.pack("!BHH", offered is not None, offered or 0, cap) + wire

    def opt(ede=b""):
        options = struct.pack("!HH", 15, len(ede)) + ede if ede else b""
        return b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(options)) + options

    for offer, cap, limit in [(None, 1232, 512), (480, 1232, 512), (1232, 1232, 1232),
                              (1400, 1232, 1232), (900, 1232, 900)]:
        for size in (limit - 1, limit, limit + 1):
            remaining = size - 41  # Header, question and TXT RR header.
            chunks = []
            while remaining:
                length = min(255, remaining - 1)
                chunks.append(bytes([length]) + b"t" * length)
                remaining -= length + 1
            wire = reply(16, [record(16, b"".join(chunks))])
            assert len(wire) == size
            yield f"txt-{offer}-{cap}-{size}", seed(wire, offer, cap)

    target = b"\x04host\x07fixture\x07example\0"
    glue = [record(1, bytes([192, 0, 2, i]), target) for i in range(25)]
    for kind, prefix in [(15, b"\0\x0a"), (33, b"\0\x0a\0\x05\x01\xbb"),
                         (64, b"\0\x01"), (65, b"\0\x01")]:
        wire = reply(kind, [record(kind, prefix + target)], [*glue, opt()])
        yield f"service-{kind}-glue", seed(wire, 512)
    soa = record(6, b"\x02ns\xc0\x0c\x04mail\xc0\x0c" + struct.pack("!5I", 1, 3600, 600, 86400, 60))
    ede = opt(b"\0\x03" + b"cached " * 80)
    marker = record(1, bytes([192, 0, 2, 1]), target)
    yield "compressed-soa-ede", seed(reply(6, [soa, marker], [ede]), 512)
    yield "compressed-a", seed(bytes.fromhex(SEEDS["compressed-a-response"]), None)


def migration_seeds(target):
    evidence = Path(__file__).resolve().parents[1] / "evidence/s02"
    if target == "legacy_zone":
        for line in (evidence / "legacy-zone/zones.tsv").read_text().splitlines():
            case, wire, *_ = line.split("\t")
            yield case, bytes.fromhex(wire)
        yield "unsupported-v4", b"DZ\x04\x01"
        return
    owner = b"\x07fixture\x07example\0"
    for line in (evidence / "private-records/records.tsv").read_text().splitlines():
        case, code, wire = line.split("\t")
        if int(code) == 65003:  # Opaque RR, outside the three private types.
            continue
        record = bytes.fromhex(wire)
        kind, _, _, length = struct.unpack_from("!HHIH", record, len(owner))
        data = record[len(owner) + 10:]
        if not record.startswith(owner) or kind != int(code) or length != len(data):
            raise ValueError(f"{case}: invalid standalone RR")
        yield case, bytes([kind - 65280]) + data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "corpus",
        nargs="?",
        type=Path,
    )
    parser.add_argument("--target", choices=("dns_datagram", "udp_response_budget", "legacy_zone", "private_rdata"),
                        default="dns_datagram")
    args = parser.parse_args()
    corpus = args.corpus or Path(__file__).parent / "corpus" / args.target
    corpus.mkdir(parents=True, exist_ok=True)
    if args.target == "udp_response_budget":
        seeds = budget_seeds()
    elif args.target == "dns_datagram":
        seeds = ((name, bytes.fromhex(value)) for name, value in SEEDS.items())
    else:
        seeds = migration_seeds(args.target)
    for name, wire in seeds:
        (corpus / name).write_bytes(wire)


if __name__ == "__main__":
    main()
