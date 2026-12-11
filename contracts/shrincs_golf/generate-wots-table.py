#!/usr/bin/env python3
"""Regenerate the cumulative WOTS counts from the pinned verifier parameters."""

import argparse
from itertools import accumulate
from pathlib import Path
from textwrap import fill

DESTINATION = Path(__file__).resolve().parent / "src/wots/wots_table.cairo"
HEADER = """//! Inclusive WOTS count prefixes in flat row order and ascending left-sum offsets.
//! Each row convolves the preceding row with width copies of one.
//! Regenerate with generate-wots-table.py.

"""
WORD_BITS = 64
MAX_HALF_LENGTH = 11
# Layer, width, left length, right length, digit sum, and N_HTX from
# the promoted 721eb1e submission, Match/SkelParams.lean.
SHAPES = (
    (0, 54, 11, 10, 444, 3932138059078085353945536883126920),
    (1, 43, 11, 11, 400, 3375594372784055822939621682083396),
    (3, 43, 11, 11, 399, 3314937321959258818499682779276580),
)


def rows(width):
    coefficients = [1]
    result = [coefficients]
    for length in range(1, MAX_HALF_LENGTH + 1):
        next_coefficients = [0] * (len(coefficients) + width - 1)
        for digit in range(width):
            for index, count in enumerate(coefficients):
                next_coefficients[digit + index] += count
        coefficients = next_coefficients
        if sum(coefficients) != width**length or sum(coefficients) >= 1 << WORD_BITS:
            raise ValueError(f"invalid count for width {width}, length {length}")
        result.append(coefficients)
    return result


def prefixes(rows):
    offsets = []
    values = []
    for row in rows:
        offsets.append(len(values))
        values.extend(accumulate(row))
    return offsets, values


def split_prefix(left, right, total):
    weights = [
        left[sum_left] * right[total - sum_left]
        if sum_left < len(left) and total - sum_left < len(right)
        else 0
        for sum_left in range(total + 1)
    ]
    return list(accumulate(weights))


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
    counts = {width: rows(width) for width in (43, 54)}
    for width, width_rows in counts.items():
        offsets, values = prefixes(width_rows)
        sections.extend((
            declaration(f"ROW_OFFSETS_{width}", "u32", offsets),
            declaration(f"CDF_{width}", "u64", values),
        ))
    for layer, width, left, right, total, radix in SHAPES:
        values = split_prefix(counts[width][left], counts[width][right], total)
        if values[-1] != radix:
            raise ValueError(f"invalid split count for layer {layer}")
        sections.append(declaration(f"SPLIT_{layer}", "u128", values))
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
