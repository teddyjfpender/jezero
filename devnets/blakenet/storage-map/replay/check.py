#!/usr/bin/env python3
"""Check the exact compact BLAKE2s map against the scratch OxCairo audit pin."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
REVISION = "5343a76c2c725b664b13525823ddb5e19190141b"
AUDIT_DIGEST = "a9d969ca28c606d8b11c346051ef7f31bcd63c2f02381b8a90700c0626dd22b18532173c21d99b6df6c399ea36f74bab"
PROFILE = bytes.fromhex("5056494400015053544300010002002001000001")
SOURCE_ID = bytes.fromhex("1f2444da5ec728c6d657d7fcbd49942b4f90380320319bbda15310b53363870f")
COMPILED_ID = bytes.fromhex("aaf48f74d8078fa3d9ed57088fe81f7c037cffc96198508aba9d8e6629a56e19")
SELECTOR = bytes.fromhex("02f67e6aeaad1ab7487a680eb9d3363a597afa7a3de33fa9bf3ae6edcb88435d")
PRIME = 2**251 + 17 * 2**192 + 1
MAX_STEPS = 800_000


def word(value):
    return value.to_bytes(32, "big")


def slot(key):
    body = (15).to_bytes(8, "big") + b"KeyedMap.values" + (1).to_bytes(8, "big") + word(key)
    digest = hashlib.blake2s(PROFILE + b"\x04" + body).digest()
    return word(int.from_bytes(digest, "big") % 2**250)


def statement(key, before, value):
    address = word(0x1234)
    return b"".join((SOURCE_ID, COMPILED_ID, SELECTOR, address, address, word(key), slot(key),
                     word(before), word(value), word(value)))


def changed(data, offset, replacement=None):
    if replacement is None:
        replacement = bytes([data[offset] ^ 1])
    return data[:offset] + replacement + data[offset + len(replacement):]


def cases(artifact):
    first = statement(23, 4, 17)
    fixed_slots = (
        "0154f8968da87110b0cc3717d44a9556fc064a30dfe61b1206aec8c41078752d",
        "00027e8c96e45e007ec26f2d1fa441a808371808c10ef1fa89fd61c34b163b24",
    )
    if tuple(slot(key).hex() for key in (23, 47)) != fixed_slots:
        raise RuntimeError("independent BLAKE2s vectors differ from the compact contract vectors")
    return (
        ("key-23", first, artifact, True),
        ("key-47", statement(47, 12, 93), artifact, True),
        ("key-zero", statement(0, 0, 0), artifact, True),
        ("last-key-and-felt", statement(2**32 - 1, 1, PRIME - 1), artifact, True),
        ("overwrite", statement(23, 17, 91), artifact, True),
        ("wrong-source", changed(first, 0), artifact, False),
        ("wrong-executable-id", changed(first, 32), artifact, False),
        ("wrong-selector", changed(first, 64), artifact, False),
        ("wrong-owner", changed(first, 159), artifact, False),
        ("wrong-key", changed(first, 191), artifact, False),
        ("wrong-slot", changed(first, 192, slot(47)), artifact, False),
        ("key-overflow", statement(2**32, 17, 91), artifact, False),
        ("noncanonical-before", statement(23, PRIME, 17), artifact, False),
        ("noncanonical-value", statement(23, 4, PRIME), artifact, False),
        ("wrong-decided", changed(first, 319), artifact, False),
        ("changed-artifact", first, changed(artifact, 557), False),
        ("wrong-artifact-size", first, artifact[:-1], False),
    )


def run_case(case, directory, audit, program):
    name, public, artifact, should_succeed = case
    directory = directory / name
    directory.mkdir()
    statement_path, public_path = directory / "input", directory / "public"
    statement_path.write_bytes(public + artifact)
    public_path.write_bytes(public)
    result = subprocess.run([audit, program, statement_path, public_path, str(MAX_STEPS)],
                            text=True, capture_output=True, timeout=20, check=False)
    success = result.returncode == 0
    assertion_failed = 'Cairovm__Errors.Vm_error("An ASSERT_EQ instruction failed:' in result.stderr
    if success != should_succeed or (not success and not assertion_failed):
        raise RuntimeError(f"{name}: {result.returncode} {result.stderr} {result.stdout}")
    if not success:
        return f"{name} rejected"
    resources = re.search(r"\bsteps=(\d+)\b", result.stdout)
    if resources is None:
        raise RuntimeError(f"{name}: missing audit step count: {result.stdout}")
    return f"{name} accepted in {resources[1]} steps"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="local pinned Perseverance source checkout")
    parser.add_argument("--compiler", type=Path, required=True, help="local Cairo 0.14.3a3 cairo-compile")
    parser.add_argument("--audit", type=Path, required=True, help="local pinned scratch OxCairo audit executable")
    parser.add_argument("--casm", type=Path, required=True, help="exact compact map CASM")
    args = parser.parse_args()
    source, compiler, audit, casm = (path.resolve(strict=True) for path in
                                    (args.source, args.compiler, args.audit, args.casm))
    head = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True, timeout=10).strip()
    version = subprocess.check_output([compiler, "--version"], text=True, timeout=10).strip()
    with audit.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha3_384").hexdigest()
    artifact = casm.read_bytes()
    role2 = PROFILE + b"\x02" + len(artifact).to_bytes(8, "big") + artifact
    if head != REVISION:
        parser.error(f"Perseverance revision must be {REVISION}, got {head}")
    if version != "cairo-compile 0.14.3a3":
        parser.error(f"cairo-compile 0.14.3a3 is required, got {version}")
    if digest != AUDIT_DIGEST:
        parser.error(f"scratch OxCairo audit SHA3-384 must be {AUDIT_DIGEST}, got {digest}")
    if len(artifact) != 19664 or hashlib.blake2s(role2).digest() != COMPILED_ID:
        parser.error("CASM differs from the pinned compact BLAKE2s executable")
    cairo_path = ":".join(str(source / path) for path in
                          ("protocol/cairo/pq-os/cairo", "protocol/cairo/commitments/cairo"))
    with TemporaryDirectory(prefix="starknet-zig-map-replay-") as temporary:
        directory = Path(temporary)
        program = directory / "compact_map_write.json"
        subprocess.run([compiler, HERE / "compact_map_write.cairo", "--cairo_path", cairo_path,
                        "--no_debug_info", "--output", program], timeout=30, check=True)
        with ThreadPoolExecutor(max_workers=3) as pool:
            for result in pool.map(lambda case: run_case(case, directory, audit, program), cases(artifact)):
                print(result, flush=True)


if __name__ == "__main__":
    main()
