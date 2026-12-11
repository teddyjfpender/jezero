#!/usr/bin/env python3
"""Freeze published PQC Suite B KATs and independently generate pure cases."""

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
COMMIT = "b392fe82d2d9770142477a576a758a233888bc0a"


def pure_vectors(checkout):
    with TemporaryDirectory(prefix="jezero-slh-blake3-oracle-") as temp:
        root = Path(temp)
        archive = root / "source.tar"
        with archive.open("wb") as output:
            subprocess.run(["git", "-C", checkout, "archive", COMMIT], stdout=output, check=True)
        with tarfile.open(archive) as pinned:
            pinned.extractall(root, filter="data")
        tests = root / "slh-dsa/tests"
        shutil.copyfile(HERE / "oracle.rs", tests / "jezero_pure.rs")
        fixture = root / "pure.json"
        subprocess.run(
            ["cargo", "test", "--locked", "--release", "-p", "slh-dsa", "--test", "jezero_pure"],
            cwd=root, env=dict(os.environ, JEZERO_SLH_BLAKE3_VECTORS=str(fixture)), check=True,
        )
        raw_cases = [json.loads((tests / name).read_text())["testGroups"]
                     for name in ("blake3_keygen.json", "blake3_sig.json")]
        return *raw_cases, json.loads(fixture.read_text())


def record(case, pure, n):
    message = bytes.fromhex(case["message"])
    context = bytes.fromhex(case.get("context", ""))
    random = bytes.fromhex(case["additionalRandomness"])
    secret = bytes.fromhex(case["sk"])
    signature = bytes.fromhex(case["signature"])
    assert len(secret) == 4 * n and len(random) in (0, n) and len(context) <= 255
    flags = int(bool(random)) | (int(pure) << 1)
    header = struct.pack(">BBHH", flags, len(context), case.get("tcId", 0), len(message))
    return header + secret + random + signature + context + message


def generate(keys, raw_signatures, pure):
    for group in keys:
        kind = group["parameterSet"]
        key = group["tests"][0]
        sk = bytes.fromhex(key["sk"])
        pk = bytes.fromhex(key["pk"])
        n = len(pk) // 2
        assert sk[:3 * n] == bytes.fromhex(key["skSeed"] + key["skPrf"] + key["pkSeed"])
        assert sk[2 * n:] == pk
        raw = [entry for entry in raw_signatures if entry["parameterSet"] == kind]
        cases = [record(entry["tests"][-1 if kind.endswith("128f") and not entry["deterministic"] else 0],
                        False, n) for entry in raw]
        cases += [record(entry, True, n) for entry in pure if entry["parameterSet"] == kind]
        assert len(cases) == 3
        (HERE / f"{kind}.kat").write_bytes(struct.pack(">HB", key["tcId"], len(cases)) + sk + pk + b"".join(cases))


if __name__ == "__main__":
    generate(*pure_vectors(Path(sys.argv[1]).resolve()))
