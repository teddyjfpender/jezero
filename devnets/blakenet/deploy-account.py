#!/usr/bin/env python3
"""Fund, deploy, and spend from a P-256 account on fresh strict Blakenets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from run import build, provision, validator


def run_suite(suite, source, pv, binaries, bundle):
    node = binaries / f"perseverance-node-{suite}"
    with node.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    print(f"{suite} node_sha256={digest}", flush=True)
    with tempfile.TemporaryDirectory(prefix=f"starknet-zig-deploy-account-{suite}-") as directory:
        scratch = Path(directory)
        network, account, _ = provision(suite, source, pv, binaries, scratch, False)
        pins = json.loads((network / "pins.json").read_text())
        genesis, authority = pins["genesis_id"], pins["authority_id"]
        client = build(suite, genesis, scratch / "example", client="deploy-account")
        proof, package = scratch / "recipient.pstc", scratch / "final.package"
        with validator(node, network, scratch, bundle, genesis, authority) as (url, _):
            height, decision, token, slot = subprocess.check_output(
                [client, url, authority, account, proof, package],
                text=True, timeout=240,
            ).split()
            verified = json.loads(subprocess.check_output(
                [node, "native-verify", "--genesis-dir", "frames", "--genesis-id", genesis,
                 "--height", height, "--decided", decision, "--package", package, "storage", proof, token, slot],
                cwd=network, text=True, timeout=20,
            ))
            if height != "3" or len(verified["entries"]) != 1 or int(verified["entries"][0]["value"], 16) != 10**18:
                raise RuntimeError("native verifier did not establish the expected 1 STRK credit")
        print(f"{suite} verified prefunding, DeployAccount, fees, class, nonces and first spend", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("blake2s", "blake3"), help="exercise one suite")
    args = parser.parse_args()
    try:
        source, binaries, pv, bundle = (
            Path(os.environ[name]).resolve(strict=True)
            for name in ("PERSEVERANCE_SOURCE", "PERSEVERANCE_BIN_DIR", "PV", "PERSEVERANCE_OX_LARGE_V3_DIR")
        )
        with (bundle / "audit").open("rb") as runtime:
            digest = hashlib.file_digest(runtime, "sha3_384").hexdigest()
    except (KeyError, OSError) as error:
        parser.error(str(error))
    print(f"oxcairo_audit_sha3_384={digest}", flush=True)
    for suite in (args.suite,) if args.suite else ("blake2s", "blake3"):
        run_suite(suite, source, pv, binaries, bundle)


if __name__ == "__main__":
    main()
