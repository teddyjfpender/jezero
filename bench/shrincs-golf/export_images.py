#!/usr/bin/env python3
"""Extract the literal program images from the pinned SHRINCS Golf winner.

The selected Lean image declarations use literal lists, aliases, concatenation,
and zero padding. The parser fails on expressions outside that grammar and
checks the final image sizes.
"""
import argparse
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import subprocess

REVISION = "721eb1ef768d7a80b1fe85584948f258de0e18c6"
MODULES = (
    ("S2795/Machine/Img.lean", "S2795.Machine.Img."),
    ("Match/Machine/Img.lean", ""),
    ("Match/Machine/ImgKeygen.lean", ""),
    ("Match/Machine/ImgSign.lean", ""),
)
PROGRAMS = {
    "keygen": ("keygenCode", "kgData", 1262, 272),
    "sign": ("signCode", "sgBootFile", 3100, 717),
    "verify": ("verifyCode", "vfBootFile", 1526, 573),
}
DECLARATION = re.compile(
    r"^(?:abbrev|def) (\w+) : List (?:\(BitVec 32\)|Byte) :=\s*"
    r"(\[[^\]]*\]|[^\n]+(?:\n[ \t]+[^\n]+)*)",
    re.MULTILINE,
)
LITERAL = re.compile(r"(0x[0-9a-fA-F]+|[0-9]+)#(8|32)")
REPLICATE = re.compile(r"List\.replicate ([0-9]+) (0#8)")
ALIAS = re.compile(r"(?:[A-Za-z0-9_]+\.)*[A-Za-z0-9_]+")


def extract(repo):
    definitions = {}
    candidate_dir = repo / "submission/ShrincsGolfCandidate"
    for path, prefix in MODULES:
        for name, expr in DECLARATION.findall((candidate_dir / path).read_text(encoding="utf-8")):
            full_name = prefix + name
            if full_name in definitions:
                raise ValueError(f"duplicate definition {full_name}")
            definitions[full_name] = (prefix, expr.strip())

    def literal(term, bits):
        match = LITERAL.fullmatch(term.strip())
        if not match or int(match[2]) != bits:
            raise ValueError(f"expected a {bits}-bit literal, got {term}")
        value = int(match[1], 0)
        if value >= 1 << bits:
            raise ValueError(f"literal out of range {term}")
        return value.to_bytes(bits // 8, "little")

    @cache
    def resolve(name, bits):
        prefix, expr = definitions[name]
        parts = []
        for part in expr.split("++"):
            part = part.strip()
            replicate = REPLICATE.fullmatch(part)
            if part.startswith("[") and part.endswith("]"):
                parts.extend(literal(item, bits) for item in part[1:-1].split(","))
            elif replicate:
                parts.append(literal(replicate[2], bits) * int(replicate[1]))
            elif ALIAS.fullmatch(part):
                parts.append(resolve(part if "." in part else prefix + part, bits))
            else:
                raise ValueError(f"unsupported expression in {name}: {part}")
        return b"".join(parts)

    for program, (code_name, data_name, words, data_bytes) in PROGRAMS.items():
        code, data = resolve(code_name, 32), resolve(data_name, 8)
        if len(code) != 4 * words or len(data) != data_bytes:
            raise ValueError(f"unexpected {program} sizes: {len(code)}, {len(data)}")
        yield program, code, data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    git = ["git", "-C", str(args.repo)]
    revision = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    status = subprocess.check_output(git + ["status", "--porcelain", "--", "submission"])
    if revision != REVISION or status:
        parser.error(f"expected clean submission at {REVISION}")
    args.output.mkdir(parents=True, exist_ok=True)
    metadata = {"sourceCommit": revision, "programs": {}}
    for program, code, data in extract(args.repo):
        entry = {"pc": 0x1000, "initialSp": ((1 << 24) - len(data)) & ~15}
        for part, payload in (("code", code), ("data", data)):
            filename = f"{program}_{part}.bin"
            (args.output / filename).write_bytes(payload)
            entry[part] = {"filename": filename, "size": len(payload),
                           "sha256": hashlib.sha256(payload).hexdigest()}
        metadata["programs"][program] = entry
    (args.output / "images.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
