#!/usr/bin/env python3
"""Render Cairo test vectors from the frozen SHRINCS Golf replay fixtures."""

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
VECTORS = PACKAGE.parents[1] / "vectors/shrincs-golf"


def fixture(filename, suffix=""):
    vector = json.loads((VECTORS / filename).read_text())
    signature = bytes.fromhex(vector["signature"])
    if (
        len(signature) != 2758
        or len(bytes.fromhex(vector["publicKey"])) != 16
        or len(bytes.fromhex(vector["message"])) != 32
        or vector["verify"]["exit_code"] != 0
    ):
        raise ValueError(f"invalid reference fixture {filename}")
    groups = [signature[i:i + 31] for i in range(0, len(signature), 31)]
    signature_rows = [f"    {hex(int.from_bytes(word, 'big'))}," for word in groups]
    return "\n".join([
        f"pub const PUBLIC_KEY{suffix}: u128 = 0x{vector['publicKey']};",
        f"pub const MESSAGE{suffix}: felt252 = 0x{vector['message']};",
        "",
        f"pub const SIGNATURE{suffix}: [felt252; {len(groups)}] = [",
        *signature_rows,
        "];",
    ])


def main():
    fixtures = [
        "//! Generated from the native SHA-256 replay vectors.",
        fixture("sha256.json"),
        fixture("sha256-shallow-layer1.json", "_SHALLOW_LAYER1"),
        fixture("sha256-shallow-layer3.json", "_SHALLOW_LAYER3"),
    ]
    (PACKAGE / "src/vectors.cairo").write_text("\n\n".join(fixtures) + "\n")


if __name__ == "__main__":
    main()
