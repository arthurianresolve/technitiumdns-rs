#!/usr/bin/env python3
"""Write reviewed synthetic DNS packets for the isolated datagram fuzzer."""

import argparse
from pathlib import Path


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "corpus",
        nargs="?",
        type=Path,
        default=Path(__file__).parent / "corpus" / "dns_datagram",
    )
    corpus = parser.parse_args().corpus
    corpus.mkdir(parents=True, exist_ok=True)
    for name, hex_bytes in SEEDS.items():
        (corpus / name).write_bytes(bytes.fromhex(hex_bytes))


if __name__ == "__main__":
    main()
