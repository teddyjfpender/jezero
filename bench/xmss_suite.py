"""Build the RFC 8391 benchmark adapter without modifying its reference source."""

from pathlib import Path
import shlex
import subprocess
from reference_checkout import checkout


ROOT = Path(__file__).resolve().parent.parent
REFERENCE_URL = "https://github.com/XMSS/xmss-reference.git"
REFERENCE_COMMIT = "171ccbd26f098542a67eb5d2b128281c80bd71a6"
SOURCES = ("params", "hash", "fips202", "hash_address", "randombytes",
           "wots", "xmss_core", "xmss_commons", "utils")


def build(directory, zig, cc, zig_flags, cc_flags):
    candidate = directory / "jezero-xmss"
    reference = directory / "rfc-xmss"
    adapter = directory / "xmss-adapter.o"
    subprocess.run([zig, "build-exe", *zig_flags, "--dep", "xmss", "-Mroot=bench/xmss.zig",
                    *zig_flags, "-Mxmss=packages/crypto/xmss/root.zig", f"-femit-bin={candidate}"],
                   cwd=ROOT, check=True)
    source = checkout(directory, "XMSS", "JEZERO_XMSS_REFERENCE", REFERENCE_URL, REFERENCE_COMMIT)
    openssl = shlex.split(subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "libcrypto"], text=True,
    ))
    subprocess.run([cc, *cc_flags, "-I", source, "-c", "bench/xmss-reference.c", "-o", adapter],
                   cwd=ROOT, check=True)
    reference_flags = cc_flags[:2]
    subprocess.run([cc, *reference_flags, adapter, *[source / f"{name}.c" for name in SOURCES],
                    *openssl, "-o", reference], check=True)
    workers = {"Jezero": candidate, "RFC8391-C": reference}
    return workers, {"commit": REFERENCE_COMMIT, "flags": reference_flags, "core": "basic"}


def inputs():
    scenarios = {name: ("RFC8391-C", iterations, name, "sha2-10-256") for name, iterations in (
        ("xmss_keygen", 1), ("xmss_verify", 512),
    )}
    return scenarios, {"sha2-10-256": ROOT / "vectors/xmss/sha2-10-256.kat"}
