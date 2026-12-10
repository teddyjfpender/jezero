#!/usr/bin/env python3
"""Copy frozen SLH-DSA cases from the source checkouts described in SOURCE.md."""

import json
from pathlib import Path
import struct
import sys


OUT = Path(__file__).resolve().parent
PREHASH = (
    "none", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA2-512/224",
    "SHA2-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128",
    "SHAKE-256",
)
PERSEVERANCE = "domains/execution/pq-blockifier/tests/fixtures/slh-sha2-128s"


def write_variant(keygen, siggen):
    key = keygen["testGroups"][0]["tests"][0]
    name = keygen["testGroups"][0]["parameterSet"]
    cases = []
    for group in siggen["testGroups"]:
        if group["signatureInterface"] != "external":
            continue
        prehash = group["preHash"] == "preHash"
        hedged = not group["deterministic"]
        if name != "SLH-DSA-SHA2-128s" and prehash != hedged:
            continue

        # The source group contains the full test population. Preserve the
        # shortest original message to constrain the checked-in fixture size.
        test = min(group["tests"], key=lambda case: (len(case["message"]), case["tcId"]))
        message = bytes.fromhex(test["message"])
        context = bytes.fromhex(test["context"])
        mode = (prehash << 1) | hedged
        header = struct.pack(">HBBHH", test["tcId"], mode, PREHASH.index(test["hashAlg"]),
                             len(context), len(message))
        cases.append(header + bytes.fromhex(test["sk"]) + bytes.fromhex(test["pk"])
                     + bytes.fromhex(test.get("additionalRandomness", ""))
                     + bytes.fromhex(test["signature"]) + context + message)

    sk = bytes.fromhex(key["sk"])
    pk = bytes.fromhex(key["pk"])
    assert sk[:len(sk) * 3 // 4] == bytes.fromhex(key["skSeed"] + key["skPrf"] + key["pkSeed"])
    assert len(cases) == (4 if name == "SLH-DSA-SHA2-128s" else 2)
    return struct.pack(">HB", key["tcId"], len(cases)) + sk + pk + b"".join(cases)


def main():
    acvp = Path(sys.argv[1]) / "vectors" / "acvp"
    out = OUT / "acvp"
    out.mkdir(exist_ok=True)
    for path in sorted((acvp / "keyGen").glob("SLH-DSA-*.json")):
        keygen = json.loads(path.read_text())
        siggen = json.loads((acvp / "sigGen" / path.name).read_text())
        (out / (path.stem + ".kat")).write_bytes(write_variant(keygen, siggen))

    source = Path(sys.argv[2]) / PERSEVERANCE
    out = OUT / "perseverance"
    out.mkdir(exist_ok=True)
    for name in ("message.bin", "public.bin", "signature.bin", "wallet-public.bin",
                 "blake2s-invoke.bin", "blake3-invoke.bin"):
        (out / name).write_bytes((source / name).read_bytes())


if __name__ == "__main__":
    main()
