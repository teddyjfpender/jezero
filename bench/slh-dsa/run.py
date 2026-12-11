#!/usr/bin/env python3
"""Measure the bundled SLH-DSA parameter sets against frozen pure-mode fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VECTORS = ROOT / "vectors" / "slh-dsa"
CONFIG = ["-Doptimize=ReleaseFast", "-Dcpu=native", "-j2"]


def file_sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def machine():
    system = platform.system()
    cpu = platform.processor() or platform.machine()
    if system == "Darwin":
        cpu = subprocess.check_output(
            ["sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=5,
        ).strip()
    return {
        "system": system,
        "version": platform.mac_ver()[0] or platform.release(),
        "architecture": platform.machine(),
        "cpu": cpu,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", default=os.environ.get("ZIG", "zig"))
    parser.add_argument("--samples", type=int, default=5, choices=range(1, 32), metavar="1..31")
    parser.add_argument("--output", type=Path, help="also save the JSON receipt to this path")
    args = parser.parse_args()
    executable = shutil.which(args.zig)
    if executable is None:
        parser.error("--zig: executable not found")
    zig = Path(executable).absolute()
    version = subprocess.check_output([zig, "version"], text=True, timeout=10).strip()
    pin = (ROOT / ".zigversion").read_text().strip()
    if version != pin:
        parser.error(f"expected Zig {pin}, found {version}")

    with tempfile.TemporaryDirectory(prefix="jezero-slh-dsa-bench-") as path:
        subprocess.run([zig, "build", *CONFIG, "--prefix", path], cwd=HERE, check=True, timeout=240)
        worker = Path(path) / "bin" / ("slh-dsa-bench.exe" if os.name == "nt" else "slh-dsa-bench")
        output = subprocess.check_output(
            [worker, VECTORS, str(args.samples)], timeout=240, text=True,
        )
    results = [json.loads(row) for row in output.splitlines()]
    for row in results:
        row["vector_sha256"] = file_sha256(VECTORS / row["vector"])
        row["sign_median_ns"] = statistics.median(row["sign_total_ns"])
        row["verify_median_ns_per_call"] = (
            statistics.median(row["verify_batch_total_ns"]) / row["verify_calls_per_sample"]
        )
    revisions = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD:packages/crypto/slh-dsa"], cwd=ROOT, text=True, timeout=5,
    ).splitlines()
    status = subprocess.check_output(
        ["git", "status", "--porcelain", "--", "packages/crypto/slh-dsa"], cwd=ROOT, text=True,
        timeout=10,
    )
    report = {
        "jezero_commit": revisions[0],
        "slh_dsa_package_tree_at_commit": revisions[1],
        "modified_package_paths": status.splitlines(),
        "benchmark_source_sha256": {
            name: file_sha256(HERE / name)
            for name in ("build.zig", "build.zig.zon", "worker.zig", "run.py")
        },
        "machine": machine(),
        "zig": version,
        "build_flags": CONFIG,
        "samples_per_variant": args.samples,
        "scenarios": results,
    }
    receipt = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(receipt, encoding="utf-8")
    print(receipt, end="")


if __name__ == "__main__":
    main()
