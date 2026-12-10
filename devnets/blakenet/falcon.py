#!/usr/bin/env python3
"""Exercise the Zig external Falcon signer on fresh, loopback-only Blakenets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

FALCON_LIBRARY_REVISION = "5145a818c9512b4a443507d3375e75dae3076af6"
SIGNER_SHA256 = "6f43184c022d3576ca3f106fb0eb86cec88481027b55dc95eedd1223e223af0b"
SIGNER_PATH = "tests/support/dev-signers/python/upstream/falcon_signer.py"
FALCON_TAG = b"PVS1\x00\x02"
SCRIPT = Path(__file__).absolute()


def signer_response(python, script, library, key, request):
    response = subprocess.run(
        [python, "-I", "-B", script, "--falcon-py", library, "--key", key],
        input=json.dumps(request), capture_output=True, text=True, check=True, timeout=25,
    )
    return json.loads(response.stdout)


def signer_words(words, expected):
    if len(words) != expected:
        raise ValueError(f"external signer returned {len(words)} words, expected {expected}")
    coefficients = [int(word, 0) for word in words]
    prime = (1 << 251) + (17 << 192) + 1
    if any(not 0 <= value < prime for value in coefficients):
        raise ValueError("external signer returned an invalid felt")
    return coefficients


def callback(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("python")
    parser.add_argument("script")
    parser.add_argument("library")
    parser.add_argument("key")
    parser.add_argument("digest")
    parser.add_argument("--tamper", action="store_true")
    args = parser.parse_args(argv)
    digest = bytes.fromhex(args.digest)
    if len(digest) != 32:
        raise ValueError("Falcon callback requires the full 32-byte PVID digest")
    response = signer_response(args.python, args.script, args.library, args.key, {
        "action": "sign-transaction", "scheme": "falcon-512", "payload": {"hash": "0x" + digest.hex()},
    })
    words = signer_words(response["signature"], 60)
    if args.tamper:
        # Change one base-q coefficient while keeping the final hint word canonical.
        words[-1] += -1 if words[-1] % 12_289 == 12_288 else 1
    sys.stdout.buffer.write(FALCON_TAG + b"".join(word.to_bytes(32, "big") for word in words))


def run_suite(suite, source, pv, binaries, bundle, python, script, library):
    from run import ROOT, build, provision_network, validator

    node = binaries / f"perseverance-node-{suite}"
    with node.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    print(f"{suite} node_sha256={digest}", flush=True)
    with tempfile.TemporaryDirectory(prefix=f"starknet-zig-falcon-{suite}-") as directory:
        scratch = Path(directory)
        key = scratch / "development-key.json"
        subprocess.run(
            [python, "-I", "-B", script, "keygen", "--falcon-py", library, "--key", key],
            check=True, timeout=150, stdout=subprocess.DEVNULL,
        )
        public_key = scratch / "public-key.bin"
        response = signer_response(python, script, library, key, {"action": "public-key"})
        words = signer_words(response["publicKey"], 29)
        public_key.write_bytes(b"".join(word.to_bytes(32, "big") for word in words))
        account = source / "protocol/cairo/pq-falcon-account/artifacts/account.sierra.json"
        placeholder = build(suite, "0" * 96, scratch / "example", client="falcon")
        sender = subprocess.check_output(
            [placeholder, "fixture-address", account, public_key], text=True, timeout=15,
        ).strip()
        network = provision_network(suite, source, pv, binaries, scratch, {
            "native_falcon_accounts": [{"salt": "0x0", "public_key": list(map(hex, words))}],
            "native_balances": [{"address": sender, "low": (1 << 64) - 1, "high": 1}],
        })
        pins = json.loads((network / "pins.json").read_text())
        genesis, authority = pins["genesis_id"], pins["authority_id"]
        client = build(suite, genesis, scratch / "example", client="falcon")
        artifacts = ROOT / "contracts/artifacts"
        proof, package = scratch / "recipient.pstc", scratch / "final.package"
        with validator(node, network, scratch, bundle, genesis, authority) as (url, _):
            height, decision, token, slot = subprocess.check_output(
                [client, "run", url, authority, account, public_key, artifacts / f"counter-{suite}.json",
                 artifacts / f"counter-{suite}.casm", proof, package, sys.executable, SCRIPT,
                 python, script, library, key],
                text=True, timeout=240,
            ).split()
            verified = json.loads(subprocess.check_output(
                [node, "native-verify", "--genesis-dir", "frames", "--genesis-id", genesis,
                 "--height", height, "--decided", decision, "--package", package,
                 "storage", proof, token, slot],
                cwd=network, text=True, timeout=20,
            ))
            if height != "2" or len(verified["entries"]) != 1 or int(verified["entries"][0]["value"], 16) != 10**18:
                raise RuntimeError("native verifier did not establish the expected 1 STRK credit")
        print(f"{suite} rejected tampered Falcon output, verified transfer and nonces, declared and matched CASM", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer-python", type=Path, required=True, help="Python executable in the local signer venv")
    parser.add_argument("--falcon-library", type=Path, required=True, help="local checkout of the pinned tprest/falcon.py")
    parser.add_argument("--suite", choices=("blake2s", "blake3"), help="exercise one suite")
    args = parser.parse_args()
    try:
        source, binaries, pv, bundle = (
            Path(os.environ[name]).resolve(strict=True)
            for name in ("PERSEVERANCE_SOURCE", "PERSEVERANCE_BIN_DIR", "PV", "PERSEVERANCE_OX_LARGE_V3_DIR")
        )
        python = args.signer_python.absolute()
        library = args.falcon_library.resolve(strict=True)
        if not python.is_file() or not os.access(python, os.X_OK):
            parser.error("--signer-python must name the executable in the prepared venv")
        if not (bundle / "audit").is_file():
            parser.error("PERSEVERANCE_OX_LARGE_V3_DIR must contain the node's qualified audit executable")
        script = source / SIGNER_PATH
        with script.open("rb") as signer:
            if hashlib.file_digest(signer, "sha256").hexdigest() != SIGNER_SHA256:
                parser.error("Perseverance checkout lacks the expected PR 636 development signer")
        git = ["git", "--no-optional-locks", "-C", library]
        revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True, timeout=10).strip()
        changed = subprocess.check_output(
            [*git, "status", "--porcelain", "--untracked-files=no"], text=True, timeout=10,
        )
        if revision != FALCON_LIBRARY_REVISION or changed:
            parser.error("--falcon-library must have the pinned revision and unchanged tracked files")
    except (KeyError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    os.umask(0o077)
    with (bundle / "audit").open("rb") as runtime:
        print(f"oxcairo_audit_sha3_384={hashlib.file_digest(runtime, 'sha3_384').hexdigest()}", flush=True)
    for suite in (args.suite,) if args.suite else ("blake2s", "blake3"):
        run_suite(suite, source, pv, binaries, bundle, python, script, library)


if __name__ == "__main__":
    if sys.argv[1:2] == ["callback"]:
        callback(sys.argv[2:])
    else:
        main()
