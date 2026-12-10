#!/usr/bin/env python3
"""Reproduce the pinned strict validator's rejection of dynamic PVID storage."""
import argparse
import collections
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from run import ROOT, provision, validator

REVISION = "5343a76c2c725b664b13525823ddb5e19190141b"


def compile_map(suite, compact, source, work, scarb, exporter):
    work.mkdir()
    (work / "src").mkdir()
    fixture = "compact-blake2s.cairo" if compact else "KeyedMap.cairo"
    (work / "src/lib.cairo").write_bytes((HERE / fixture).read_bytes())
    dependency = "" if compact else f"pq_storage = {{ path = {json.dumps(str(source / 'protocol/cairo/pq-storage'))} }}"
    (work / "Scarb.toml").write_text(f"""[package]
name = "pvid_dynamic_map"
version = "0.1.0"
edition = "2024_07"

[dependencies]
starknet = "=2.19.0"
{dependency}

[dev-dependencies]
cairo_test = "=2.19.0"

[features]
blake2s = []
blake3 = []

[[target.starknet-contract]]
sierra = true
""")
    subprocess.run([scarb, "--offline", "fmt", "--check"], cwd=work, check=True, timeout=30)
    for action in ("test", "build"):
        subprocess.run([scarb, "--offline", action, "--features", suite], cwd=work, check=True, timeout=60)
    sierra = work / "KeyedMap.sierra.json"
    compiled = work / "KeyedMap.casm"
    candidate = work / "target/dev/pvid_dynamic_map_KeyedMap.contract_class.json"
    with sierra.open("wb") as output:
        subprocess.run(["jq", "-c", "del(.sierra_program_debug_info) | .abi |= tojson", candidate],
                       check=True, timeout=15, stdout=output)
    with compiled.open("wb") as output:
        subprocess.run([exporter, suite, sierra], check=True, timeout=30, stdout=output)
    image = json.loads(compiled.read_bytes())
    hints = collections.Counter(next(iter(hint)) for _, group in image["hints"] for hint in group)
    print(f"{suite} CASM bytes={compiled.stat().st_size} words={len(image['bytecode'])} hints={dict(sorted(hints.items()))}",
          flush=True)
    return sierra, compiled


def run_suite(suite, compact, source, pv, binaries, bundle, scarb, exporter):
    node = binaries / f"perseverance-node-{suite}"
    with tempfile.TemporaryDirectory(prefix=f"starknet-zig-map-{suite}-") as directory:
        scratch = Path(directory)
        sierra, compiled = compile_map(suite, compact, source, scratch / "contract", scarb, exporter)
        network, account, address = provision(suite, source, pv, binaries, scratch, False)
        pins = json.loads((network / "pins.json").read_text())
        genesis, authority = pins["genesis_id"], pins["authority_id"]
        rejection = "invalid hex" if compact else "CASM text bound"
        reason = "UnsupportedHintOperand" if compact else "CasmTextBound"
        with validator(node, network, scratch, bundle, genesis, authority) as (url, _):
            subprocess.run(
                ["node", ROOT / "bindings/ts/test/live-storage-map.mjs", suite, url, genesis, authority,
                 address, account, sierra, compiled, rejection, reason],
                check=True, timeout=210,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("blake2s", "blake3"), help="exercise one suite")
    parser.add_argument("--compact", action="store_true", help="exercise the compact BLAKE2s implementation")
    args = parser.parse_args()
    if args.compact and args.suite == "blake3":
        parser.error("--compact exercises BLAKE2s")
    try:
        source, binaries, pv, bundle, exporter = (
            Path(os.environ[name]).resolve(strict=True) for name in (
                "PERSEVERANCE_SOURCE", "PERSEVERANCE_BIN_DIR", "PV", "PERSEVERANCE_OX_LARGE_V3_DIR",
                "PERSEVERANCE_CASM_EXPORTER",
            )
        )
        if not (bundle / "audit").is_file():
            parser.error("PERSEVERANCE_OX_LARGE_V3_DIR must contain the validator's audit executable")
        revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True, timeout=10).strip()
        if revision != REVISION:
            parser.error(f"Perseverance source revision must be {REVISION}")
        scarb = os.environ.get("SCARB", "scarb")
        version = subprocess.check_output([scarb, "--version"], text=True, timeout=10).split()[1]
        if version != "2.19.0":
            parser.error(f"Scarb 2.19.0 is required (found {version})")
    except (KeyError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    suites = ("blake2s",) if args.compact else (args.suite,) if args.suite else ("blake2s", "blake3")
    for suite in suites:
        run_suite(suite, args.compact, source, pv, binaries, bundle, scarb, exporter)


if __name__ == "__main__":
    main()
