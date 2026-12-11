#!/usr/bin/env python3
"""Interleave checked Stark ECDSA workloads over six frozen public transcripts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import tempfile


BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parents[1]
FIXTURE = ROOT / "vectors/starknet/rust-oracle.json"
SCENARIOS = ("sign_checked", "verify_compressed_x")
IMPLEMENTATIONS = ("Jezero", "starknet-crypto")
FIELDS = ("fixture_private_key", "message", "public", "r", "s", "v")
ZIG_FLAGS = ("-OReleaseFast", "-mcpu=native")
RUST_FLAGS = "-C target-cpu=native"
U64_MASK = (1 << 64) - 1


def output(command, **kwargs):
    return subprocess.check_output(command, cwd=ROOT, text=True, **kwargs).strip()


def workload(scratch, iterations):
    fixture = FIXTURE.read_bytes()
    rows = [tuple(int(row[key], 16) for key in FIELDS) for row in json.loads(fixture)["ecdsa"]]
    if len(rows) != 6 or any(row[5] not in (0, 1) for row in rows):
        raise ValueError("expected six Stark ECDSA fixtures with canonical parities")
    binary = scratch / "fixtures.bin"
    binary.write_bytes(b"".join(
        b"".join(word.to_bytes(32, "big") for word in row[:5]) + bytes([row[5]]) for row in rows
    ))
    cycle = {
        "sign_checked": sum(r ^ s ^ v for _, _, _, r, s, v in rows),
        "verify_compressed_x": sum(row[3] for row in rows),
    }
    checksums = {name: (total * (iterations // len(rows))) & U64_MASK for name, total in cycle.items()}
    return binary, hashlib.sha256(fixture).hexdigest(), checksums


def build(scratch, zig, cargo):
    zig_binary = scratch / "jezero"
    subprocess.run(
        [zig, "build-exe", *ZIG_FLAGS, "--dep", "stark-ecdsa", f"-Mroot={BENCH / 'worker.zig'}",
         *ZIG_FLAGS, "--dep", "starknet-hash", "-Mstark-ecdsa=packages/crypto/stark-ecdsa/root.zig",
         *ZIG_FLAGS, "-Mstarknet-hash=packages/crypto/starknet-hash/root.zig", f"-femit-bin={zig_binary}"],
        cwd=ROOT, check=True, timeout=180,
    )
    target = scratch / "rust-target"
    env = dict(os.environ, RUSTFLAGS=RUST_FLAGS)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(
        [cargo, "build", "--offline", "--locked", "--release", "--manifest-path", BENCH / "Cargo.toml",
         "--target-dir", target], cwd=ROOT, env=env, check=True, timeout=180,
    )
    return dict(zip(IMPLEMENTATIONS, (zig_binary, target / "release/jezero_stark_ecdsa_reference")))


def measure(args, fixture, checksums, binaries):
    results = {name: {"checksum": f"{checksums[name]:016x}", "rounds": []} for name in SCENARIOS}
    for index in range(args.rounds):
        rotation = index % len(SCENARIOS)
        order = IMPLEMENTATIONS if index % 2 == 0 else IMPLEMENTATIONS[::-1]
        for name in SCENARIOS[rotation:] + SCENARIOS[:rotation]:
            elapsed = {}
            for implementation in order:
                lines = output([binaries[implementation], name, fixture, str(args.iterations), str(args.samples)],
                               timeout=180).splitlines()
                if len(lines) != args.samples:
                    raise ValueError(f"{implementation} {name} returned the wrong number of samples")
                elapsed[implementation] = []
                for line in lines:
                    nanoseconds, checksum = line.split()
                    if int(checksum, 16) != checksums[name] or int(nanoseconds) <= 0:
                        raise ValueError(f"{implementation} {name} produced an invalid sample: {line}")
                    elapsed[implementation].append(int(nanoseconds))
            results[name]["rounds"].append({"order": order, "elapsed_ns": elapsed})
    for case in results.values():
        elapsed = [item["elapsed_ns"] for item in case["rounds"]]
        case["ns_per_call"] = {
            label: {
                "median": round(median([median(row[label]) for row in elapsed]) / args.iterations, 3),
                "minimum": round(min(min(row[label]) for row in elapsed) / args.iterations, 3),
            }
            for label in IMPLEMENTATIONS
        }
        case["paired_jezero_to_reference_ratio"] = round(median([
            median(row["Jezero"]) / median(row["starknet-crypto"]) for row in elapsed
        ]), 6)
    return results


def machine():
    cpu = platform.processor() or platform.machine()
    if platform.system() == "Darwin":
        cpu = output(["sysctl", "-n", "machdep.cpu.brand_string"])
    elif (cpuinfo := Path("/proc/cpuinfo")).is_file():
        cpu = next((line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                    if line.startswith("model name")), cpu)
    return {"cpu": cpu, "platform": platform.platform(), "logical_cpus": os.cpu_count()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", default=os.environ.get("ZIG", "zig"))
    parser.add_argument("--cargo", default=os.environ.get("CARGO", "cargo"))
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--iterations", type=int, default=96)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if min(args.rounds, args.samples, args.iterations) <= 0 or args.iterations % 6 != 0:
        parser.error("positive rounds, samples, and iterations are required, with iterations a multiple of six")
    zig_version = output([args.zig, "version"])
    if zig_version != (ROOT / ".zigversion").read_text().strip():
        parser.error(f"--zig must point to the workspace's pinned Zig (found {zig_version})")
    rust_version = output(["rustc", "--version"])
    with tempfile.TemporaryDirectory(prefix="jezero-stark-ecdsa-") as directory:
        scratch = Path(directory)
        fixture, fixture_sha256, checksums = workload(scratch, args.iterations)
        binaries = build(scratch, args.zig, args.cargo)
        results = measure(args, fixture, checksums, binaries)

    receipt = json.dumps({
        "schema_version": 1,
        "workspace_commit": output(["git", "rev-parse", "HEAD"]),
        "benchmark_sources_sha256": {
            name: hashlib.sha256((BENCH / name).read_bytes()).hexdigest()
            for name in ("run.py", "worker.zig", "src/main.rs", "Cargo.toml", "Cargo.lock")
        },
        "machine": machine(),
        "toolchain": {
            "zig": {"version": zig_version, "flags": ZIG_FLAGS},
            "rust": {"version": rust_version, "flags": RUST_FLAGS, "starknet-crypto": "0.8.1"},
        },
        "workload": {
            "fixture": str(FIXTURE.relative_to(ROOT)), "fixture_sha256": fixture_sha256,
            "fixtures": 6, "rounds": args.rounds, "samples_per_round": args.samples,
            "calls_per_sample": args.iterations, "warmup_calls": 24,
        },
        "results": results,
    }, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(receipt, encoding="utf-8")
    else:
        print(receipt, end="")


if __name__ == "__main__":
    main()
