#!/usr/bin/env python3
"""Render Cairo constants from the promoted verifier and native replay vector."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

PACKAGE = Path(__file__).resolve().parent
VECTORS = PACKAGE.parents[1] / "vectors/shrincs-golf"


def array(name, kind, values, columns):
    rows = [f"pub const {name}: [{kind}; {len(values)}] = ["]
    for i in range(0, len(values), columns):
        rows.append("    " + ", ".join(hex(value) for value in values[i:i + columns]) + ",")
    return "\n".join([*rows, "];"])


def read_image(directory, pin):
    data = (directory / pin["filename"]).read_bytes()
    if len(data) != pin["size"] or hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError(f"{pin['filename']} differs from the promoted verifier")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, required=True)
    args = parser.parse_args()
    metadata = json.loads((VECTORS / "images.json").read_text())
    pins = metadata["programs"]["verify"]
    code = read_image(args.images, pins["code"])
    data = read_image(args.images, pins["data"])
    image = "\n\n".join([
        "// SPDX-License-Identifier: Apache-2.0\n"
        f"//! Generated from the promoted verifier at {metadata['sourceCommit']}.",
        array("CODE", "u32", struct.unpack("<1526I", code), 8),
        array("DATA", "u64", struct.unpack("<72Q", data + bytes(3)), 5),
    ])
    (PACKAGE / "src/image.cairo").write_text(image + "\n")

    vector = json.loads((VECTORS / "sha256.json").read_text())
    signature = bytes.fromhex(vector["signature"])
    if len(signature) != 2758 or len(bytes.fromhex(vector["publicKey"])) != 16:
        raise ValueError("Unexpected reference signature or key length")
    words = [int.from_bytes(signature[i:i + 31], "big") for i in range(0, len(signature), 31)]
    fixture = "\n\n".join([
        "//! Generated from the native SHA-256 replay vector.",
        f"pub const PUBLIC_KEY: u128 = 0x{vector['publicKey']};\n"
        f"pub const MESSAGE: felt252 = 0x{vector['message']};",
        array("SIGNATURE", "felt252", words, 1),
    ])
    (PACKAGE / "src/vectors.cairo").write_text(fixture + "\n")


if __name__ == "__main__":
    main()
