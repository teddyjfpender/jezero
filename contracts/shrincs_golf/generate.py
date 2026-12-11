#!/usr/bin/env python3
"""Render Cairo test vectors from the frozen SHRINCS Golf replay fixtures."""

import argparse
import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
VECTORS = PACKAGE.parents[1] / "vectors/shrincs-golf"


def fixture(filename, oracle, suffix=""):
    vector = json.loads((VECTORS / filename).read_text())
    signature = bytes.fromhex(vector["signature"])
    if (
        vector["oracle"] != f"{oracle} full input bytes; experimental"
        or len(signature) != 2758
        or len(bytes.fromhex(vector["publicKey"])) != 16
        or len(bytes.fromhex(vector["message"])) != 32
        or vector["verify"]["exit_code"] != 0
    ):
        raise ValueError(f"invalid reference fixture {filename}")
    groups = [signature[i:i + 31] for i in range(0, len(signature), 31)]
    signature_rows = [f"    {hex(int.from_bytes(word, 'big'))}," for word in groups]
    message_name = f"pub const MESSAGE{suffix}: felt252 ="
    message = f"{message_name} 0x{vector['message']};"
    if len(message) > 100:
        message = f"{message_name}\n    0x{vector['message']};"
    return "\n".join([
        f"pub const PUBLIC_KEY{suffix}: u128 = 0x{vector['publicKey']};",
        message,
        "",
        f"pub const SIGNATURE{suffix}: [felt252; {len(groups)}] = [",
        *signature_rows,
        "];",
    ])


def render(oracle, fixtures):
    definitions = [f"//! Generated from the native {oracle} replay vectors."]
    definitions.extend(fixture(filename, oracle, suffix) for filename, suffix in fixtures)
    return "\n\n".join(definitions) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check generated fixtures without writing")
    args = parser.parse_args()
    sources = {
        "vectors.cairo": render("SHA-256", (
            ("sha256.json", ""),
            ("sha256-shallow-layer1.json", "_SHALLOW_LAYER1"),
            ("sha256-shallow-layer3.json", "_SHALLOW_LAYER3"),
        )),
        "blake_vectors.cairo": render("BLAKE2s-256", (
            ("blake2s.json", ""),
            ("blake2s-message-1.json", "_ONE"),
            ("blake2s-message-5.json", "_FIVE"),
            ("blake2s-message-8.json", "_EIGHT"),
        )),
    }
    for filename, code in sources.items():
        destination = PACKAGE / "src" / filename
        if args.check:
            if not destination.exists() or destination.read_text() != code:
                parser.exit(1, f"{destination} differs from its frozen fixtures\n")
        else:
            destination.write_text(code)


if __name__ == "__main__":
    main()
