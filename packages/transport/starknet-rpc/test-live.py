#!/usr/bin/env python3
"""Exercise the provider against an owned stock Starknet Devnet process."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

PACKAGE = Path(__file__).resolve().parent
DEVNET = os.environ.get("STARKNET_DEVNET", "starknet-devnet")
ZIG = os.environ.get("ZIG", "zig")
INITIAL_BALANCE = 10**21
MINT_AMOUNT = 37


def http_json(url, data=None):
    payload = None if data is None else json.dumps(data).encode()
    with urllib.request.urlopen(
        urllib.request.Request(url, payload, {"Content-Type": "application/json"}),
        timeout=5,
    ) as response:
        return json.load(response)


def rpc(url, method, params):
    response = http_json(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in response:
        raise RuntimeError(f"{method}: {response['error']['message']}")
    return response["result"]


def wait_for_local_endpoint(process, log_path, pattern=r"listening on 127\.0\.0\.1:(\d+)"):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        match = re.search(pattern, log_path.read_text())
        if match:
            return f"http://127.0.0.1:{int(match[1])}"
        if process.poll() is not None:
            raise RuntimeError(f"temporary devnet exited with status {process.returncode}")
        time.sleep(0.05)
    raise TimeoutError("temporary devnet did not publish its loopback endpoint")


def test_live(signed, local_signed, counter, perseverance_node, perseverance_signed, perseverance_counter):
    subprocess.run([DEVNET, "--version"], check=True)
    with tempfile.TemporaryDirectory(prefix="starknet-zig-rpc-") as directory:
        scratch = Path(directory)
        out_dir = scratch / "zig-out"
        subprocess.run([ZIG, "build", "-p", out_dir], cwd=PACKAGE, check=True)
        oracle = scratch / "oracle"
        oracle_executable = oracle / "debug/starknet-zig-devnet-sign-oracle"
        if signed or perseverance_signed:
            subprocess.run(
                [
                    "cargo", "build", "--locked", "--manifest-path",
                    PACKAGE / "test-oracle/Cargo.toml", "--target-dir", oracle,
                ],
                check=True,
            )
        executable = out_dir / "bin/starknet-rpc-live"
        local_executable = out_dir / "bin/starknet-account-live"
        artifacts = []
        if local_signed or perseverance_counter:
            subprocess.run(
                [ZIG, "build", "live-starknet", "-p", out_dir],
                cwd=PACKAGE.parents[1] / "sdk",
                check=True,
            )
        if counter or perseverance_counter:
            artifacts = build_counter(scratch)
        log_path = scratch / "devnet.log"
        with log_path.open("w") as log:
            process = subprocess.Popen(
                [
                    DEVNET, "--host", "127.0.0.1", "--port", "0", "--accounts", "1",
                    "--seed", "42", "--chain-id", "TESTNET",
                    "--initial-balance", str(INITIAL_BALANCE),
                ],
                cwd=scratch,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                base = wait_for_local_endpoint(process, log_path)
                rpc_url = base + "/rpc"
                predeployed = rpc(rpc_url, "devnet_getPredeployedAccounts", [])[0]
                account = predeployed["address"]
                mint = rpc(
                    rpc_url, "devnet_mint",
                    {"address": account, "amount": MINT_AMOUNT, "unit": "FRI"},
                )
                storage = rpc(
                    rpc_url, "starknet_getStorageAt",
                    {"contract_address": account, "key": "0x0", "block_id": "latest"},
                )
                signature = []
                if signed:
                    digest = subprocess.check_output([executable, account], text=True).strip()
                    signature = subprocess.check_output(
                        [oracle_executable, digest],
                        input=predeployed["private_key"], text=True,
                    ).split()
                subprocess.run(
                    [executable, rpc_url, account, mint["tx_hash"], storage,
                     hex(INITIAL_BALANCE + MINT_AMOUNT), *signature],
                    check=True,
                    timeout=60,
                )
                if local_signed:
                    stock_artifacts = artifacts if counter else []
                    subprocess.run(
                        [local_executable, rpc_url, account, predeployed["public_key"], *stock_artifacts],
                        input=predeployed["private_key"], text=True, check=True, timeout=60,
                    )
            finally:
                stop(process)
        if perseverance_node is not None:
            test_perseverance_node(
                perseverance_node, scratch, executable,
                oracle_executable if perseverance_signed else None,
                (local_executable, artifacts) if perseverance_counter else None,
            )


def build_counter(scratch):
    source = PACKAGE.parents[2] / "contracts"
    counter = scratch / "contracts"
    counter.mkdir()
    for name in ("Scarb.toml", "Scarb.lock", ".tool-versions"):
        shutil.copyfile(source / name, counter / name)
    shutil.copytree(source / "counter", counter / "counter")
    subprocess.run(
        [os.environ.get("SCARB", "scarb"), "--offline", "build", "--features", "starknet"],
        cwd=counter, check=True,
    )
    return [
        counter / "target/dev/sdk_counter_Counter.contract_class.json",
        counter / "target/dev/sdk_counter_Counter.compiled_contract_class.json",
    ]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_perseverance_node(node, scratch, executable, oracle, counter):
    log_path = scratch / "starknet-node.log"
    signed = oracle is not None or counter is not None
    overrides = ["--chain-config-override=block_time=2s"] if signed else []
    with log_path.open("w") as log:
        process = subprocess.Popen(
            [
                str(node.resolve()), "--devnet", "--devnet-contracts", "1",
                "--l1-sync-disabled", "--rpc-port", "0", "--rpc-admin-port", "0",
                "--base-path", scratch / "perseverance-node", *overrides,
            ],
            cwd=scratch,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            base = wait_for_local_endpoint(
                process, log_path, pattern=r"JSON-RPC[^\n]+127\.0\.0\.1:(\d+)"
            )
            fixture = perseverance_account(process, log_path, include_private_key=signed)
            account = fixture[0]
            signature = []
            if oracle is not None:
                digest = subprocess.check_output(
                    [executable, "--perseverance-digest", account], text=True,
                ).strip()
                signature = subprocess.check_output(
                    [oracle, digest], input=fixture[1], text=True,
                ).split()
            subprocess.run([executable, "--perseverance", base, account, *signature], check=True, timeout=60)
            if counter is not None:
                sdk, artifacts = counter
                subprocess.run(
                    [sdk, "--perseverance", base + "/rpc/v0_10", account, *artifacts],
                    input=fixture[1], text=True, check=True, timeout=60,
                )
        finally:
            stop(process)


def perseverance_account(process, log_path, include_private_key):
    deadline = time.monotonic() + 15
    pattern = r"\(#1\) Address: (0x[0-9a-fA-F]{1,64})\b"
    if include_private_key:
        pattern += r"\s+Private key: (0x[0-9a-fA-F]{1,64})\b"
    while time.monotonic() < deadline:
        account = re.search(pattern, log_path.read_text())
        if account:
            return account.groups()
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError("temporary Perseverance devnet did not publish its disposable account")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signed", action="store_true", help="also submit a V3 Invoke signed by the test-only oracle")
    parser.add_argument("--local-signed", action="store_true", help="also run the opt-in Zig signer and connected-account UDC deployment")
    parser.add_argument("--counter", action="store_true", help="also declare and execute the Scarb-built Starknet counter fixture with the local signer")
    parser.add_argument("--perseverance-node", type=Path, help="also verify 0.9.0 and 0.10.2 on this Starknet node executable")
    parser.add_argument(
        "--perseverance-signed", action="store_true",
        help="also submit and verify a signed V3 STRK transfer on the supplied Starknet node",
    )
    parser.add_argument(
        "--perseverance-counter", action="store_true",
        help="also declare and exercise the Scarb counter on the supplied Starknet node",
    )
    args = parser.parse_args()
    if (args.perseverance_signed or args.perseverance_counter) and args.perseverance_node is None:
        parser.error("Perseverance write tests require --perseverance-node")
    test_live(
        args.signed, args.local_signed or args.counter, args.counter,
        args.perseverance_node, args.perseverance_signed, args.perseverance_counter,
    )
