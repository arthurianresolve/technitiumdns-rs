#!/usr/bin/env python3
"""Generate public synthetic draft-07 DNSSEC fixtures independently of Rust.

Requires OpenSSL with ML-DSA-44 and PyCryptodome with cSHAKE128. All outputs,
including the disposable signing key, go to a new scratch directory. Only the
public wire files and provenance may be reviewed for a fixture commit.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

import Crypto
from Crypto.Hash import cSHAKE128


def name(text):
    return b"".join(bytes([len(label)]) + label.encode("ascii")
                    for label in text.rstrip(".").split(".")) + b"\0"


def record(owner, kind, data):
    return name(owner) + struct.pack("!HHIH", kind, 1, 60, len(data)) + data


def response(owner, kind, records):
    return (struct.pack("!HHHHHH", 0x1919, 0x8400, 1, len(records), 0, 0)
            + name(owner) + struct.pack("!HH", kind, 1) + b"".join(records))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    key_path = args.output / "synthetic-private.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-44", "-out", str(key_path)], check=True)
    public = subprocess.check_output(["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"])
    # SubjectPublicKeyInfo for id-ml-dsa-44; no private material is exported.
    assert public[:22].hex() == "30820532300b06096086480165030403110382052100"
    public = public[-1312:]
    zone = "mtl.example."
    host = "www.mtl.example."
    dnskey = struct.pack("!HBB", 257, 3, 19) + public
    acc = sum(value << (8 if i % 2 == 0 else 0) for i, value in enumerate(dnskey))
    key_tag = (acc + (acc >> 16)) & 0xFFFF

    def sig_input(owner, kind):
        return (struct.pack("!HBBIIIH", kind, 19, len(owner.rstrip(".").split(".")),
                            60, 2_100_000_000, 1_700_000_000, key_tag) + name(zone))

    def sign_batch(items, sid_byte):
        # Fixed, public test-only identifiers and randomizers make hash inputs
        # independently inspectable. Production signers must use fresh entropy.
        sid = bytes([sid_byte]) * 32
        randomizer = bytes(range(16))
        messages = [sig_input(owner, kind) + record(owner, kind, data)
                    for owner, kind, data in items]
        leaves = [cSHAKE128.new(custom=b"MTLLEAF", data=sid + randomizer
                               + struct.pack("!Q", i) + b"\0" + msg).read(16)
                  for i, msg in enumerate(messages)]
        assert len(items) in (1, 2)
        right = len(items) - 1
        root = (leaves[0] if len(items) == 1 else
                cSHAKE128.new(custom=b"MTLINT", data=sid + struct.pack("!QQ", 0, right)
                              + leaves[0] + leaves[1]).read(16))
        ladder = b"\0\0" + sid + struct.pack("!HQQ", 1, 0, right) + root
        ladder_path = args.output / f"ladder-{sid_byte}.bin"
        ladder_path.write_bytes(ladder)
        signed = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                          "-inkey", str(key_path), "-in", str(ladder_path)])
        assert len(signed) == 2420
        signed_ladder = ladder + struct.pack("!I", len(signed)) + signed
        result = []
        for i, (owner, kind, _) in enumerate(items):
            condensed = (b"\0\0" + sid + randomizer + struct.pack("!QQQH", i, 0, right, right)
                         + (leaves[1 - i] if right else b""))
            result.append((sig_input(owner, kind) + condensed,
                           sig_input(owner, kind) + condensed + signed_ladder))
        return result

    key_signature = sign_batch([(zone, 48, dnskey)], 0x71)[0][1]
    a = bytes([192, 0, 2, 19])
    aaaa = bytes.fromhex("20010db8000000000000000000000019")
    signatures = sign_batch([(host, 1, a), (host, 28, aaaa)], 0x72)
    outputs = {
        "mtl_dnskey.wire": response(zone, 48, [record(zone, 48, dnskey), record(zone, 46, key_signature)]),
        # The first RRSIG has the full ladder, as required by draft-07 5.4,
        # but its covered AAAA RRset comes after A in the data order.
        "mtl_deduplicated.wire": response(host, 1, [record(host, 1, a), record(host, 28, aaaa),
            record(host, 46, signatures[1][1]), record(host, 46, signatures[0][0])]),
        "mtl_full.wire": response(host, 1, [record(host, 1, a), record(host, 28, aaaa),
            record(host, 46, signatures[1][1]), record(host, 46, signatures[0][1])]),
    }
    for filename, wire in outputs.items():
        (args.output / filename).write_bytes(wire)
    provenance = {
        "generator": "tools/reference/generate_mtl_dnssec.py",
        "draft": "draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07",
        "openssl": subprocess.check_output(["openssl", "version"], text=True).strip(),
        "pycryptodome": Crypto.__version__, "algorithm": 19, "dnskey_tag": key_tag,
        "rrsig_inception": 1_700_000_000, "rrsig_expiration": 2_100_000_000,
        "ds_sha256": hashlib.sha256(name(zone) + dnskey).hexdigest(),
        "sha256": {filename: hashlib.sha256(wire).hexdigest() for filename, wire in outputs.items()},
    }
    (args.output / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
