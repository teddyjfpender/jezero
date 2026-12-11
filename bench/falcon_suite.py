"""Falcon-512 SHAKE and native BLAKE2s benchmark inputs and workers."""

import json
from pathlib import Path
import re
import struct
import subprocess
from reference_checkout import checkout


ROOT = Path(__file__).resolve().parent.parent
REFERENCE_URL = "https://github.com/PQClean/PQClean.git"
REFERENCE_COMMIT = "0586a824fc0d49df0b6b6e9179d8d15d06d0974f"
NATIVE_BEFORE_COMMIT = "a00c5b5dbae99f79dda5990fad92100183d682c5"
MODULUS = 12289
MASK = (1 << 128) - 1
SOURCES = ("codec", "common", "fft", "fpr", "keygen", "pqclean", "rng", "sign", "vrfy")


def fixture_words(text, name, expected):
    content = text.split(f"pub fn {name}()", 1)[1].split("array![", 1)[1].split("]", 1)[0]
    words = [int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", content)]
    if len(words) != expected:
        raise ValueError("invalid Falcon fixture array")
    return words


def unpack(words):
    coefficients = []
    for i, word in enumerate(words):
        limbs = [(word & MASK, 9), (word >> 128, 9)] if i < 28 else [(word & MASK, 8), (word >> 128, 0)]
        for limb, digits in limbs:
            for _ in range(digits):
                limb, digit = divmod(limb, MODULUS)
                coefficients.append(digit)
            if limb != 0:
                raise ValueError("noncanonical Falcon fixture coefficient encoding")
    return coefficients


def invert_evaluation(values):
    # The Cairo fixture packs h evaluated at the 512 roots of x^512 + 1.
    # Recover coefficient h for PQClean's standard public-key encoding.
    roots = [1479, MODULUS - 1479]
    square_roots = {v * v % MODULUS: v for v in range(1, MODULUS // 2 + 1)}
    while len(roots) < 512:
        roots = [child for root in roots for child in
                 (square_roots[root], MODULUS - square_roots[root])]
    result = [0] * 512
    for coefficient, root in zip(values, roots):
        inverse = pow(root, -1, MODULUS)
        value = coefficient
        for i in range(512):
            result[i] = (result[i] + value) % MODULUS
            value = value * inverse % MODULUS
    inverse_degree = pow(512, -1, MODULUS)
    return [value * inverse_degree % MODULUS for value in result]


def inputs(directory):
    text = (ROOT / "vectors/falcon/shake.cairo").read_text()
    known = json.loads((ROOT / "vectors/falcon/demo-key.public.json").read_text())
    message = int(re.search(r"pub fn msg\(\).*?\{\s*(\d+)", text, re.S)[1])
    key = fixture_words(text, "public_key", 29)
    signature = fixture_words(text, "signature", 60)
    demo = [int(value, 16) for value in known["public_key"]]
    if invert_evaluation(unpack(demo)) != known["h"]:
        raise ValueError("Falcon inverse evaluation does not match the coefficient-domain fixture")
    salt = b"".join(word.to_bytes(20, "little") for word in signature[29:31])
    coefficients = struct.pack(">1024H", *invert_evaluation(unpack(key)), *unpack(signature[:29]))
    packed = b"".join(word.to_bytes(32, "big") for word in key + signature)
    target = directory / "falcon-shake.bin"
    target.write_bytes(message.to_bytes(32, "big") + salt + coefficients + packed)
    return ({"falcon_shake_verify": ("PQClean-C", 128, "falcon_shake_verify", "falcon_shake")},
            {"falcon_shake": target})


def native_inputs(directory):
    data = json.loads((ROOT / "vectors/perseverance/falcon-native.json").read_text())
    row = next(record for record in data["vectors"] if record["suite"] == "blake2s")
    digest = bytes.fromhex(row["digest"])
    signature = bytes.fromhex(row["signature"])
    if len(data["public_key"]) != 29 or len(digest) != 32 or digest[0] < 128 or len(signature) != 60 * 32:
        raise ValueError("Invalid full-width native Falcon fixture")
    key = b"".join(int(word, 16).to_bytes(32, "big") for word in data["public_key"])
    target = directory / "falcon-native.bin"
    target.write_bytes(digest + key + signature)
    return ({"falcon_blake2s_verify": ("Jezero-before", 128, "falcon_blake2s_verify", "falcon_native")},
            {"falcon_native": target})


def build_jezero(zig, zig_flags, source, binary):
    subprocess.run([zig, "build-exe", *zig_flags, "--dep", "falcon", "-Mroot=bench/falcon.zig",
                    *zig_flags, f"-Mfalcon={source}", f"-femit-bin={binary}"],
                   cwd=ROOT, check=True)


def build_before(directory, zig, zig_flags, revision):
    commit = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
                                     cwd=ROOT, text=True).strip()
    source = directory / "falcon-before.zig"
    source.write_bytes(subprocess.check_output(["git", "show", f"{commit}:packages/crypto/falcon/root.zig"], cwd=ROOT))
    binary = directory / "jezero-falcon-before"
    build_jezero(zig, zig_flags, source, binary)
    return binary, commit


def build(directory, zig, cc, zig_flags, cc_flags):
    candidate = directory / "jezero-falcon"
    reference = directory / "pqclean-falcon"
    adapter = directory / "falcon-adapter.o"
    build_jezero(zig, zig_flags, "packages/crypto/falcon/root.zig", candidate)
    source = checkout(directory, "PQClean", "JEZERO_PQCLEAN_REFERENCE", REFERENCE_URL, REFERENCE_COMMIT)
    clean = source / "crypto_sign" / "falcon-512" / "clean"
    common = source / "common"
    includes = ["-I", clean, "-I", common]
    subprocess.run([cc, *cc_flags, *includes, "-c", "bench/falcon-reference.c", "-o", adapter],
                   cwd=ROOT, check=True)
    reference_flags = cc_flags[:2]
    subprocess.run([cc, *reference_flags, *includes, adapter, *[clean / f"{name}.c" for name in SOURCES],
                    common / "fips202.c", common / "randombytes.c", "-o", reference], check=True)
    return {"Jezero": candidate, "PQClean-C": reference}, {
        "commit": REFERENCE_COMMIT, "flags": reference_flags, "implementation": "falcon-512/clean",
    }
