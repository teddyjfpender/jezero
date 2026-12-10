#!/usr/bin/env python3
"""Generate the Node and Bun FFI signatures from the public C header."""
from pathlib import Path
import argparse
import re


def kind(c_type):
    if "*" in c_type or "[" in c_type:
        return "p"
    for c_name, ffi in (("uint32_t", "n"), ("sz_status", "n"), ("void", '"void"')):
        if re.match(rf"^{c_name}\b", c_type.strip()):
            return ffi
    raise ValueError(f"unrecognized ABI type {c_type!r}")


def generate(header):
    text = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
    declarations = re.findall(r"^\s*((?:uint32_t|uint8_t\s*\*|void|sz_status)\s*)\b(sz_\w+)\(([^;]*)\);", text, re.M)
    rows = [
        "// Generated from abi/include/starknet_zig.h by generate-abi.py.",
        'const p = "pointer";',
        'const n = "u32";',
        "const api = (args, returns = n) => ({ args, returns });",
        "",
        "export const signatures = {",
    ]
    for result, name, args in declarations:
        arguments = [] if args.strip() == "void" else [kind(arg) for arg in args.split(",")]
        output = kind(result)
        suffix = "" if output == "n" else f", {output}"
        rows.append(f"  {name}: api([{', '.join(arguments)}]{suffix}),")
    rows.extend(["};", ""])
    return "\n".join(rows)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--check", action="store_true", help="fail on an outdated signature table")
    args = options.parse_args()
    binding = Path(__file__).resolve().parent
    header = binding.parent.parent / "abi/include/starknet_zig.h"
    destination = binding / "abi-signatures.mjs"
    js = generate(header.read_text())
    if args.check:
        if js != destination.read_text():
            raise SystemExit("the generated ABI signatures differ from starknet_zig.h")
    else:
        destination.write_text(js)


if __name__ == "__main__":
    main()
