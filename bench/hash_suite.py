"""Workers and public inputs for the standalone hash benchmark suite."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import struct
import subprocess


ROOT = Path(__file__).resolve().parent.parent
XKCP_COMMIT = "79847d2922fff4470ca640dfa9de4fd9ea8be43a"
XKCP_SOURCE = "Standalone/CompactFIPS202/C/Keccak-readable-and-compact.c"
XKCP_SHA256 = "7d25b518f28b4b9be141495dde205621fdb528e880596ef9507d30ba1b937dc9"
ALGORITHMS = {
    "blake2s": (("libb2", "libb2"), ("RustCrypto-BLAKE2s", "rustcrypto")),
    "blake3": (("BLAKE3-Rust", "blake3-rust"), ("BLAKE3-C", "blake3-c")),
    "sha384": (("OpenSSL", "openssl"),),
    "sha3_384": (("OpenSSL", "openssl"), ("XKCP-compact", "xkcp")),
    "keccak256": (("OpenSSL", "openssl"), ("XKCP-compact", "xkcp")),
}


def inputs(directory):
    official = ROOT / "vectors/hashes"
    nist = json.loads((official / "nist.json").read_text())
    rfc = json.loads((official / "rfc7693.json").read_text())
    blake3 = json.loads((official / "blake3.json").read_text())
    b3_case = next(case for case in blake3["cases"] if case["input_len"] == 1025)
    known = {
        "blake2s": (b"abc", bytes.fromhex(rfc["blake2s"])),
        "blake3": (bytes(i % 251 for i in range(1025)), bytes.fromhex(b3_case["hash"])[:32]),
        "sha384": tuple(bytes.fromhex(nist["SHA384"][4][field]) for field in ("input", "output")),
        "sha3_384": tuple(bytes.fromhex(nist["SHA3_384"][4][field]) for field in ("input", "output")),
        "keccak256": (b"", bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")),
    }
    scenarios, files = {}, {}
    for size, count in ((64, 32768), (4096, 2048)):
        corpus = hashlib.shake_256(b"jezero:hash-bench:1" + size.to_bytes(4, "big")).digest(size * 128)
        for algorithm, references in ALGORITHMS.items():
            case = f"{algorithm}_{size}"
            files[case] = directory / f"{case}.bin"
            message, digest = known[algorithm]
            files[case].write_bytes(struct.pack(">III", len(message), len(digest), size) + message + digest + corpus)
            for label, tag in references:
                scenarios[f"{case}_{tag}"] = (label, count, f"{algorithm}:{tag}", case)
    return scenarios, files


def xkcp_source(directory):
    xkcp = directory / "xkcp-compact.c"
    local = os.getenv("JEZERO_XKCP_SOURCE")
    if local:
        xkcp.write_bytes(Path(local).read_bytes())
    else:
        subprocess.run(
            ["curl", "--fail", "--location", "--silent", "--show-error", "--max-time", "30",
             f"https://raw.githubusercontent.com/XKCP/XKCP/{XKCP_COMMIT}/{XKCP_SOURCE}", "-o", xkcp],
            check=True,
        )
    if hashlib.sha256(xkcp.read_bytes()).hexdigest() != XKCP_SHA256:
        raise ValueError("XKCP compact source differs from its SHA-256 pin")
    return xkcp


def compile_blake3(cc, directory, path, cc_flags):
    base = path / "c"
    sources = {"blake3": [], "blake3_dispatch": [], "blake3_portable": []}
    arch = platform.machine()
    if arch in ("arm64", "aarch64"):
        sources["blake3_neon"] = []
        backend = "native NEON"
    elif arch in ("x86_64", "amd64"):
        sources.update({
            "blake3_sse2": ["-msse2"],
            "blake3_sse41": ["-msse4.1"],
            "blake3_avx2": ["-mavx2"],
            "blake3_avx512": ["-mavx512f", "-mavx512vl"],
        })
        backend = "runtime SSE2/SSE4.1/AVX2/AVX512"
    else:
        backend = "portable"
    files = []
    for source, flags in sources.items():
        obj = directory / f"{source}.o"
        subprocess.run([cc, *cc_flags, *flags, "-c", base / f"{source}.c", "-o", obj], check=True)
        files.append(obj)
    return files, backend


def build(directory, zig, cc, cargo, zig_flags, cc_flags, rust_flags):
    zig_path = directory / "jezero-hash"
    rust_target = directory / "hash-rust"
    c_path = directory / "hash-c"
    modules = ["blake", "sha2", "keccak"]
    dependencies = [flag for name in modules for flag in ("--dep", name)]
    roots = [flag for name in modules for flag in (*zig_flags, f"-M{name}=packages/crypto/{name}/root.zig")]
    subprocess.run([zig, "build-exe", *zig_flags, *dependencies, "-Mroot=bench/hash.zig",
                    *roots, f"-femit-bin={zig_path}"], cwd=ROOT, check=True)
    manifest = "bench/hash-reference/Cargo.toml"
    subprocess.run([cargo, "build", "--quiet", "--locked", "--release", "--manifest-path", manifest,
                    "--target-dir", rust_target], cwd=ROOT, env=dict(os.environ, RUSTFLAGS=rust_flags), check=True)
    metadata = json.loads(subprocess.check_output(
        [cargo, "metadata", "--locked", "--format-version", "1", "--manifest-path", manifest],
        cwd=ROOT, text=True,
    ))
    b3 = next(entry for entry in metadata["packages"] if entry["name"] == "blake3")
    source = Path(b3["manifest_path"]).parent
    objects, backend = compile_blake3(cc, directory, source, cc_flags)
    compact = xkcp_source(directory)
    pkg_flags = shlex.split(subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "libcrypto", "libb2"], text=True,
    ))
    subprocess.run([cc, *cc_flags, "-I", source / "c", "bench/hash-reference/hash.c", *objects,
                    compact, *pkg_flags, "-o", c_path], cwd=ROOT, check=True)
    rust = rust_target / "release" / "jezero_hash_bench_reference"
    libraries = {
        "libb2": subprocess.check_output(["pkg-config", "--modversion", "libb2"], text=True).strip(),
        "RustCrypto-BLAKE2s": "0.10.6",
        "BLAKE3": {"version": b3["version"], "c_backend_build": backend},
        "XKCP-compact": {"commit": XKCP_COMMIT, "sha256": XKCP_SHA256},
    }
    workers = {"Jezero": zig_path, "BLAKE3-Rust": rust, "RustCrypto-BLAKE2s": rust,
               **{name: c_path for name in ("libb2", "BLAKE3-C", "OpenSSL", "XKCP-compact")}}
    return workers, libraries
