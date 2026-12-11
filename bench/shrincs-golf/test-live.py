#!/usr/bin/env python3
"""Measure a public-test SHRINCS account on an owned stock Starknet Devnet."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parents[1]
PACKAGE = "sdk_shrincs_golf"
ARTIFACT = f"{PACKAGE}_ShrincsGolfAccount"


def artifact_prefix(args, scratch):
    if args.artifact_prefix is not None:
        return args.artifact_prefix.resolve()
    target = scratch / "target"
    contracts = ROOT / "contracts"
    features = ["--features", "blake2s"] if args.oracle == "blake2s" else []
    subprocess.run(
        [args.scarb, "--offline", "--manifest-path", contracts / "Scarb.toml",
         "--target-dir", target, "build", "--package", PACKAGE, *features],
        cwd=contracts, stdout=sys.stderr, check=True, timeout=180,
    )
    return target / "dev" / ARTIFACT


def smoke(args):
    stock = runpy.run_path(str(ROOT / "packages/transport/starknet-rpc/test-live.py"))
    devnet_version = subprocess.check_output([args.devnet, "--version"], text=True, timeout=10).strip()
    with tempfile.TemporaryDirectory(prefix="jezero-shrincs-stock-") as directory:
        scratch = Path(directory)
        artifact = artifact_prefix(args, scratch)
        for extension in (".contract_class.json", ".compiled_contract_class.json"):
            if not Path(f"{artifact}{extension}").is_file():
                raise FileNotFoundError(f"{artifact}{extension}")
        log_path = scratch / "devnet.log"
        with log_path.open("w") as log:
            process = subprocess.Popen(
                [args.devnet, "--host", "127.0.0.1", "--port", "0", "--accounts", "1",
                 "--seed", "42", "--chain-id", "TESTNET",
                 "--initial-balance", "100000000000000000000000000"],
                cwd=scratch, stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                base = stock["wait_for_local_endpoint"](process, log_path)
                result = subprocess.run(
                    [args.node, "--input-type=module", "-", base, scratch, artifact,
                     args.images.resolve(), BENCH / "replay_vectors.py", sys.executable, args.oracle],
                    cwd=ROOT / "bindings/ts", input=(BENCH / "live.mjs").read_text(encoding="utf-8"),
                    stdout=subprocess.PIPE, text=True, check=True, timeout=360,
                )
            finally:
                stock["stop"](process)
    report = {"devnet": devnet_version, **json.loads(result.stdout)}
    receipt = json.dumps(report, indent=2) + "\n"
    if args.receipt is not None:
        args.receipt.write_text(receipt, encoding="utf-8")
    print(receipt, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", choices=("sha256", "blake2s"), required=True)
    parser.add_argument("--images", type=Path, required=True, help="directory from export_images.py")
    parser.add_argument("--devnet", required=True, help="stock Starknet Devnet binary, name or path")
    parser.add_argument("--scarb", default="scarb", help="Scarb executable for the selected artifact")
    parser.add_argument("--node", default="node", help="Node.js executable for the Jezero client")
    parser.add_argument("--artifact-prefix", type=Path, help="prebuilt artifact path without the JSON suffix")
    parser.add_argument("--receipt", type=Path, help="write the successful measurement as JSON")
    args = parser.parse_args()
    for name in ("devnet", "node", "scarb"):
        if name == "scarb" and args.artifact_prefix is not None:
            continue
        executable = shutil.which(getattr(args, name))
        if executable is None:
            parser.error(f"--{name}: executable not found")
        setattr(args, name, str(Path(executable).absolute()))
    if not (args.images / "images.json").is_file():
        parser.error("--images must contain images.json from export_images.py")
    smoke(args)


if __name__ == "__main__":
    main()
