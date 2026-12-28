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
        from udp_budget_cases import (
            budget_seeds,
            udp_response_dnssec_seeds,
            udp_response_regression_seeds,
        )
        seeds = (*budget_seeds(), *udp_response_regression_seeds(), *udp_response_dnssec_seeds())
    elif args.target == "dns_datagram":
        seeds = ((name, bytes.fromhex(value)) for name, value in SEEDS.items())
    else:
        seeds = migration_seeds(args.target)
    for name, wire in seeds:
        (corpus / name).write_bytes(wire)


if __name__ == "__main__":
    main()
