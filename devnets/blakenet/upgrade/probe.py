#!/usr/bin/env python3
"""Compare strict admission of an upgrade against pure calls of different widths."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from run import ZIG, provision, validator

PIN = dict(line.split("=", 1) for line in (HERE.parent / "PIN").read_text().splitlines() if "=" in line)


def compile_fixture(suite, scratch, address, scarb, exporter):
    project = scratch / "cairo"
    (project / "src").mkdir(parents=True)
    source = (HERE / "fixture.cairo").read_text().replace("ADMIN_ADDRESS", address)
    (project / "src" / "lib.cairo").write_text(source)
    (project / "Scarb.toml").write_text('''[package]
name = "strict_upgrade"
version = "0.1.0"
edition = "2024_07"

[dependencies]
starknet = "=2.19.0"

[[target.starknet-contract]]
sierra = true
''')
    subprocess.run([scarb, "--offline", "build"], cwd=project, check=True, timeout=45)
    artifacts = []
    for name in ("Original", "Updated"):
        generated = project / "target" / "dev" / f"strict_upgrade_{name}.contract_class.json"
        sierra = project / f"{name}.sierra.json"
        casm = project / f"{name}.casm"
        with sierra.open("wb") as file:
            subprocess.run(["jq", "-c", "del(.sierra_program_debug_info) | .abi |= tojson", generated],
                           stdout=file, check=True, timeout=10)
        with casm.open("wb") as file:
            subprocess.run([exporter, suite, sierra], stdout=file, check=True, timeout=15)
        artifacts.extend([sierra, casm])
    return artifacts


def run_suite(suite, source, pv, binaries, bundle, exporter, scarb):
    node = binaries / f"perseverance-node-{suite}"
    with node.open("rb") as file:
        print(f"{suite} node_sha256={hashlib.file_digest(file, 'sha256').hexdigest()}", flush=True)
    with tempfile.TemporaryDirectory(prefix=f"jezero-replace-{suite}-") as directory:
        scratch = Path(directory)
        network, account, address = provision(suite, source, pv, binaries, scratch, False)
        artifacts = compile_fixture(suite, scratch, address, scarb, exporter)
        pins = json.loads((network / "pins.json").read_text())
        genesis, authority = pins["genesis_id"], pins["authority_id"]
        prefix = scratch / "probe"
        subprocess.run([ZIG, "build", "-j4", "--prefix", prefix, f"-Dsuite={suite}", f"-Dgenesis={genesis}"],
                       cwd=HERE, check=True, timeout=90)
        client = prefix / "bin" / "blakenet-upgrade"
        frames = network / "frames"
        with validator(node, network, scratch, bundle, genesis, authority) as (url, _):
            subprocess.run([client, url, authority, account, *artifacts,
                            frames / "genesis.bin", frames / "consensus-genesis.bin"], check=True, timeout=160)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("blake2s", "blake3"), help="exercise one suite")
    args = parser.parse_args()
    try:
        source, binaries, pv, bundle, exporter = (
            Path(os.environ[name]).resolve(strict=True) for name in (
                "PERSEVERANCE_SOURCE", "PERSEVERANCE_BIN_DIR", "PV", "PERSEVERANCE_OX_LARGE_V3_DIR",
                "PERSEVERANCE_CASM_EXPORTER",
            )
        )
        revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True, timeout=10).strip()
        if revision != PIN["source_revision"]:
            parser.error(f"Perseverance source revision must be {PIN['source_revision']}")
        scarb = os.environ.get("SCARB", "scarb")
        version = subprocess.check_output([scarb, "--version"], timeout=10, text=True).split()[1]
        if version != "2.19.0":
            parser.error(f"Scarb 2.19.0 is required (found {version})")
        with (bundle / "audit").open("rb") as audit:
            print(f"oxcairo_audit_sha3_384={hashlib.file_digest(audit, 'sha3_384').hexdigest()}", flush=True)
    except (KeyError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    for suite in (args.suite,) if args.suite else ("blake2s", "blake3"):
        run_suite(suite, source, pv, binaries, bundle, exporter, scarb)


if __name__ == "__main__":
    main()
