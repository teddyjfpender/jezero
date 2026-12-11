#!/usr/bin/env python3
"""Regenerate the cumulative WOTS counts from the pinned verifier parameters."""

import argparse
from itertools import accumulate
from pathlib import Path
from textwrap import fill

DESTINATION = Path(__file__).resolve().parent / "src/hypertree/wots_table.cairo"
HEADER = """//! Cumulative WOTS word counts for widths 43 and 54 and half-lengths 0..11.
//! For each length k, start from coefficient 1 at k=0 and convolve with w ones.
//! Store inclusive prefix sums through floor(k*(w-1)/2) in flat row order.
//! The reflected half follows from symmetry. Pack consecutive u64 values low first.
//! Regenerate with generate-wots-table.py.

"""
WORD_BITS = 64
MAX_HALF_LENGTH = 11


def tables(width):
    coefficients = [1]
    offsets = []
    totals = []
    prefix_values = []
    for length in range(MAX_HALF_LENGTH + 1):
        offsets.append(len(prefix_values))
        maximum = length * (width - 1)
        prefix_values.extend(accumulate(coefficients[:maximum // 2 + 1]))
        total = sum(coefficients)
        if total != width**length or total >= 1 << WORD_BITS:
            raise ValueError(f"invalid count for width {width}, length {length}")
        totals.append(total)
        next_coefficients = [0] * (len(coefficients) + width - 1)
        for digit in range(width):
            for index, count in enumerate(coefficients):
                next_coefficients[digit + index] += count
        coefficients = next_coefficients
    if len(prefix_values) % 2:
        prefix_values.append(0)
    packed = [
        low | (high << WORD_BITS)
        for low, high in zip(prefix_values[::2], prefix_values[1::2], strict=True)
    ]
    return offsets, totals, packed


def declaration(name, kind, values):
    prefix = f"pub const {name}: [{kind}; {len(values)}] = ["
    contents = ", ".join(map(str, values))
    inline = f"{prefix}{contents}];"
    if len(inline) <= 100:
        return inline
    lines = fill(contents + ",", width=100, initial_indent="    ", subsequent_indent="    ",
                 break_long_words=False, break_on_hyphens=False)
    return f"{prefix}\n{lines}\n];"


def render():
    sections = []
    for width in (43, 54):
        offsets, totals, packed = tables(width)
        sections.extend((
            declaration(f"ROW_OFFSETS_{width}", "u32", offsets),
            declaration(f"TOTAL_COUNTS_{width}", "u64", totals),
            declaration(f"PACKED_CDF_{width}", "u128", packed),
        ))
    return HEADER + "\n\n".join(sections) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check the committed table")
    args = parser.parse_args()
    result = render()
    if args.check:
        if DESTINATION.read_text() != result:
            raise SystemExit("generated WOTS tables differ")
    else:
        DESTINATION.write_text(result)


if __name__ == "__main__":
    main()
