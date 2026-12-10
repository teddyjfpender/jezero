#!/usr/bin/env python3
"""Regenerate the Stark Pedersen affine window table from public curve parameters."""
from pathlib import Path

P = (1 << 251) + 17 * (1 << 192) + 1
BETA = 0x06f21413efbe40de150e596d72f7a8c5609ad26c15c915c1f4cdfcb99cee9e89
BASES = (
    (0x0234287dcbaffe7f969c748655fca9e58fa8120b6d56eb0c1080d17957ebe47b,
     0x03b056f100f96fb21e889527d41f4e39940135dd7a6c94cc6ed0268ee89e5615),
    (0x04fa56f376c83db33f9dab2656558f3399099ec1de5e3018b7a6932dba8aa378,
     0x03fa0984c931c9e38113e0c0e47e4401562761f92a7a23b45168f4e80ff5b54d),
    (0x04ba4cc166be8dec764910f75b45f74b40c690c74709e90f3aa372f0bd2d6997,
     0x0040301cf5c1751f4b971e46c4ede85fcac5c59a5ce5ae7c48151f27b24b219c),
    (0x054302dcb0e6cc1c6e44cca8f61a63bb2ca65048d53fb325d36ff12c49a58202,
     0x01b77b3e37d13504b348046268d8ae25ce98ad783c25561a879dcc77e99c2426),
)


def add(left, right):
    x1, y1 = left
    x2, y2 = right
    if left == right:
        numerator, denominator = 3 * x1 * x1 + 1, 2 * y1
    else:
        numerator, denominator = y2 - y1, x2 - x1
    slope = numerator * pow(denominator, -1, P) % P
    x = (slope * slope - x1 - x2) % P
    y = (slope * (x1 - x) - y1) % P
    assert (y * y - x * x * x - x - BETA) % P == 0
    return x, y


def generate():
    output = bytearray()
    for base, windows in zip(BASES, (62, 1, 62, 1), strict=True):
        for _ in range(windows):
            multiple = base
            for _ in range(15):
                for coordinate in multiple:
                    # Encode coordinates in Montgomery form for direct use by Zig.
                    output.extend((coordinate * (1 << 256) % P).to_bytes(32, "big"))
                multiple = add(multiple, base)
            base = multiple
    return output


if __name__ == "__main__":
    Path(__file__).with_name("pedersen-window4.bin").write_bytes(generate())
