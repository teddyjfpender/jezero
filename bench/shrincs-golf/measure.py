#!/usr/bin/env python3
"""Measure bundled SHRINCS Golf Invoke validation in the pinned Cairo runner."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts"
PACKAGE = "sdk_shrincs_golf"
VARIANTS = {
    "sha256": ("reference_vectors", "reference_tests::validate_invoke_with_the_reference_signature"),
    "blake2s": (
        "blake2s,reference_vectors",
        "blake_reference_tests::validate_blake2s_invoke_with_the_reference_signature",
    ),
}


def fixture(oracle, root=ROOT):
    path = root / "vectors/shrincs-golf" / f"{oracle}.json"
    encoded = path.read_bytes()
    data = json.loads(encoded)
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "message": data["message"],
        "public_key": data["publicKey"],
        "signature_bytes": len(bytes.fromhex(data["signature"])),
    }


def measure(scarb, target, oracle, root=ROOT):
    features, test = VARIANTS[oracle]
    result = subprocess.run(
        [
            scarb, "--offline", "--target-dir", target, "test", "--package", PACKAGE,
            "--features", features, "--filter", test, "--print-resource-usage",
        ],
        cwd=root / "contracts", env={**os.environ, "RAYON_NUM_THREADS": "1"}, timeout=120,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    output = result.stdout
    counters = re.findall(
        rf"^test {PACKAGE}::{re.escape(test)} \.\.\. ok \(gas usage est\.: (\d+)\)\n"
        r" +steps: (\d+)\n +memory holes: (\d+)\n"
        r" +builtins: \((.*)\)\n +syscalls: \((.*)\)$",
        output, re.MULTILINE,
    )
    if result.returncode or len(counters) != 1:
        raise SystemExit(f"{oracle}: expected one successful resource measurement\n{output}")
    gas, steps, holes, builtins, syscalls = counters[0]
    return {
        "oracle": oracle,
        "cairo_test_gas_estimate": int(gas),
        "cairo_steps": int(steps),
        "memory_holes": int(holes),
        "builtins": json.loads("{" + builtins + "}"),
        "syscalls": json.loads("{" + syscalls + "}"),
    }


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



def input_state(root):
    subprocess.run(
        [sys.executable, "-B", root / "contracts/shrincs_golf/generate.py", "--check"],
        check=True,
    )
    paths = [
        "contracts/.tool-versions", "contracts/Scarb.toml", "contracts/Scarb.lock",
        "contracts/shrincs_golf", "vectors/shrincs-golf",
    ]
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    status = subprocess.check_output(
        ["git", "status", "--porcelain", "--", *paths], cwd=root, text=True,
    )
    return {
        "jezero_commit": commit,
        "modified_input_paths": status.splitlines(),
        "inputs": {oracle: fixture(oracle, root) for oracle in VARIANTS},
    }


def sample_comparison(scarb, directory, before):
    samples = []
    for oracle in VARIANTS:
        pair = (("before", before), ("candidate", ROOT))
        for label, root in (*pair, *reversed(pair)):
            counts = measure(scarb, directory / label / oracle, oracle, root)
            samples.append({"implementation": label, **counts})
        if samples[-4] != samples[-1] or samples[-3] != samples[-2]:
            raise SystemExit(f"{oracle}: repeated Cairo resource counters differ")
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scarb", default=os.environ.get("SCARB", "scarb"))
    parser.add_argument("--before", type=Path, help="clean Jezero worktree for paired before/after measurements")
    parser.add_argument("--output", type=Path, help="also save the JSON receipt to this path")
    args = parser.parse_args()
    executable = shutil.which(args.scarb)
    if executable is None:
        parser.error("--scarb: executable not found")
    scarb = Path(executable).absolute()
    version = subprocess.check_output([scarb, "--version"], cwd=CONTRACTS, text=True, timeout=10)
    pin = next(
        row.split() for row in (CONTRACTS / ".tool-versions").read_text().splitlines()
        if row.startswith("scarb ")
    )
    if version.split()[:2] != pin:
        parser.error(f"expected {' '.join(pin)}, found {version.splitlines()[0]}")

    current = input_state(ROOT)
    before = args.before.resolve() if args.before is not None else None
    baseline = input_state(before) if before is not None else None
    if baseline is not None:
        if baseline["modified_input_paths"] or (before / "contracts/.tool-versions").read_bytes() != (
            CONTRACTS / ".tool-versions"
        ).read_bytes():
            parser.error("--before needs clean input paths and the same toolchain pin")
        if baseline["inputs"] != current["inputs"]:
            parser.error("--before must use the same frozen account fixtures")
    with tempfile.TemporaryDirectory(prefix="jezero-shrincs-measure-") as directory:
        scratch = Path(directory)
        if before is None:
            order = ("sha256", "blake2s", "blake2s", "sha256")
            samples = [measure(scarb, scratch / oracle, oracle) for oracle in order]
            if samples[0] != samples[3] or samples[1] != samples[2]:
                raise SystemExit("Repeated Cairo resource counters differ")
        else:
            samples = sample_comparison(scarb, scratch, before)
    report = {
        "jezero_commit": current["jezero_commit"],
        "modified_input_paths": current["modified_input_paths"],
        "machine": machine(),
        "scarb_version": version.splitlines(),
        "workload": "Cairo test for account construction and V3 Invoke validation",
        "rayon_threads": 1,
        "inputs": current["inputs"],
        "samples": samples,
    }
    if baseline is not None:
        report["before_commit"] = baseline["jezero_commit"]
    receipt = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(receipt, encoding="utf-8")
    print(receipt, end="")


if __name__ == "__main__":
    main()
