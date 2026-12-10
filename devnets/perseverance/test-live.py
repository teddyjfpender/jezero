#!/usr/bin/env python3
"""Run the Zig SDK against a pinned, locally provisioned mixed PQ devnet."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


FIXTURE = Path(__file__).resolve().parent
ROOT = FIXTURE.parents[1]
SOURCE_COMMIT = "5343a76c2c725b664b13525823ddb5e19190141b"
SIGNER = Path("tests/support/dev-signers")
FALCON_CLASS = 0x06A2EC8EA4779CD8B7CB505EA5E7AE585C71A018628218B90C85372F575122EF
SLH_CLASS = 0x0103CD6C7A6B4A24CA3C9E1199ED434A28D46D146CAEB314050F53A6EF99C0D1
RELAYER_REFUND = "1000000000000000000"


def capture(command, timeout):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(command[0]).name} failed: {result.stderr.strip()}")
    return result.stdout


def verified_bundle(directory, manifest):
    checksums = {}
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not match or match[2] in checksums:
            raise ValueError(f"invalid or duplicate SHA256 entry in {manifest}")
        checksums[match[2]] = match[1].lower()

    names = "perseverance-node-dev", "network-genesis-dev"
    binaries = [directory / name for name in names]
    for name, path in zip(names, binaries):
        with path.open("rb") as data:
            actual = hashlib.file_digest(data, "sha256").hexdigest()
        if actual != checksums.get(name):
            raise ValueError(f"SHA256 mismatch or missing pin for {name}")
    if "dev-profile: enabled" not in capture([binaries[0], "--version"], 10).splitlines():
        raise RuntimeError("pinned node binary does not enable the dev profile")
    return binaries


def build_signers(source, scratch, with_slh):
    archive = subprocess.check_output(["git", "-C", source, "archive", SOURCE_COMMIT, SIGNER])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        tree.extractall(scratch, filter="data")
    signer = scratch / SIGNER
    examples = signer / "examples"
    examples.mkdir(exist_ok=True)
    shutil.copyfile(FIXTURE / "falcon-signature.rs", examples / "zig_falcon_signature.rs")
    targets = ["--example", "zig_falcon_signature"]
    if with_slh:
        shutil.copyfile(FIXTURE / "slh-witness.rs", examples / "zig_slh_witness.rs")
        targets.extend(["--example", "zig_slh_witness"])
    out = scratch / "rust-out"
    subprocess.run(
        ["cargo", "+1.96.1", "build", "--locked", "--offline", "--manifest-path", signer / "Cargo.toml",
         "--target-dir", out, *targets],
        check=True,
    )
    return out / "debug/examples"


def fixture_key(run, filename):
    key = Path(filename).resolve(strict=True)
    if not key.is_relative_to(run.resolve()) or key.stat().st_mode & 0o777 != 0o600:
        raise RuntimeError("key file is outside this fixture or lacks mode 0600")
    return key


def test_mixed(args, scratch, run, node, genesis):
    signers = build_signers(args.perseverance_source, scratch, args.slh_sdk)
    zig_out = scratch / "zig-out"
    subprocess.run(
        [os.environ.get("ZIG", "zig"), "build", "live-starknet", "-p", zig_out],
        cwd=ROOT / "packages/sdk", check=True,
    )
    manifest = json.loads(capture(
        [args.operator, "devnet", "up", "--dev", "--pq-only", "--validators", "1",
         "--account-scheme", "falcon-512-shake=1,slh-dsa=1", "--seed", "7", "--run-dir", run,
         "--node-bin", node, "--genesis-bin", genesis, "--json", "--startup-timeout", "30"],
        timeout=50,
    ))
    accounts = {account["scheme"]: account for account in manifest["accounts"]}
    falcon = accounts["falcon-512-shake"]
    slh = accounts["slh-dsa-sha2-128s"]
    if (manifest["schema"] != 2 or not manifest["pq_only"] or
            manifest["relayer"]["scheme"] != "falcon-512-shake" or
            int(falcon["class_hash"], 16) != FALCON_CLASS or int(slh["class_hash"], 16) != SLH_CLASS):
        raise RuntimeError("operator returned an unexpected mixed PQ manifest")
    key = fixture_key(run, falcon["key_file"])
    url = manifest["validators"][0]["rpc"]
    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", url):
        raise RuntimeError("mixed devnet left loopback")
    sdk = zig_out / "bin/starknet-account-live"
    url += "/rpc/v0_10"
    subprocess.run(
        [sdk, "--perseverance-falcon", url, falcon["address"], signers / "zig_falcon_signature", key],
        check=True, timeout=60,
    )
    if args.slh_sdk:
        slh_key = fixture_key(run, slh["key_file"])
        relayer_key = fixture_key(run, run / "config/net/accounts/relayer")
        for form, cut in [("transaction", "auto"), ("outside", "three")]:
            subprocess.run(
                [sdk, "--perseverance-slh", url, slh["address"], signers / "zig_slh_witness", slh_key,
                 manifest["relayer"]["address"], signers / "zig_falcon_signature", relayer_key, form, cut],
                check=True, timeout=90,
            )
    if args.slh_reference:
        operator_slh_reference(args, run, slh["index"])


def operator_slh_reference(args, run, account_index):
    result = json.loads(capture(
        [args.operator, "devnet", "transfer", "--run-dir", run, "--from", str(account_index),
         "--to", "0x124", "--amount", "41", "--wallet-bin", args.wallet, "--timeout", "20", "--json"],
        timeout=120,
    ))
    parts = result["parts"]
    functions = [part["function"] for part in parts]
    if (functions not in (["verify_lower", "verify_upper"], ["verify_lower", "verify_middle", "verify_upper"]) or
            any(part["execution_status"] != "SUCCEEDED" for part in parts) or
            result["refund"] != RELAYER_REFUND or result["block_number"] <= parts[-1]["block_number"]):
        raise RuntimeError("operator relay reference returned unexpected receipts")
    for part in parts:
        print(f"Operator SLH reference {part['function']} {part['transaction_hash']} block {part['block_number']}", flush=True)
    print(f"Operator SLH reference account Invoke {result['transaction_hash']} block {result['block_number']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--perseverance-source", type=Path, required=True, help="Git checkout containing the pinned signer commit")
    parser.add_argument("--dev-bundle", type=Path, required=True, help="directory containing the dev-profile node and genesis binaries")
    parser.add_argument("--bundle-manifest", type=Path, help="SHA256 manifest, defaults to SHA256SUMS in the bundle")
    parser.add_argument("--operator", type=Path, required=True, help="compatible Perseverance operator CLI")
    parser.add_argument("--slh-sdk", action="store_true", help="also run SDK-owned SLH transaction and outside relays")
    parser.add_argument("--slh-reference", action="store_true", help="also run the operator's external SLH relay workflow")
    parser.add_argument("--wallet", type=Path, help="network-wallet binary for --slh-reference")
    args = parser.parse_args()
    if args.slh_reference and args.wallet is None:
        parser.error("--slh-reference requires --wallet")
    args.operator = args.operator.resolve(strict=True)
    if args.wallet is not None:
        args.wallet = args.wallet.resolve(strict=True)
    bundle = args.dev_bundle.resolve(strict=True)
    node, genesis = verified_bundle(bundle, args.bundle_manifest or bundle / "SHA256SUMS")
    scratch = Path(tempfile.mkdtemp(prefix="starknet-zig-mixed-pq-"))
    run = scratch / "run"
    try:
        test_mixed(args, scratch, run, node, genesis)
    finally:
        if run.exists():
            try:
                capture([args.operator, "devnet", "reset", "--run-dir", run, "--yes"], timeout=25)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"could not stop the owned devnet. Run data kept at {run}") from exc
        shutil.rmtree(scratch)


if __name__ == "__main__":
    main()
