#!/usr/bin/env python3
"""Provision a fresh strict chain and exercise the Zig provider and P-256 account."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
ZIG = os.environ.get("ZIG", "zig")
PUBLIC_ACCOUNT = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
# RFC 8032 public test vector, restricted to a fresh loopback network.
VOTER_KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
VOTER_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def build(suite, genesis, prefix, *, client=None):
    flags = [f"-Dexample-{client}"] if client else []
    subprocess.run(
        [ZIG, "build", "--prefix", prefix, "-j4",
         f"-Dexample-suite={suite}", f"-Dexample-genesis={genesis}", *flags],
        cwd=ROOT, check=True, timeout=90,
    )
    return prefix / "bin" / (f"blakenet-{client}" if client else "blakenet")


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def ready(child, url, genesis, authority):
    data = b'{"jsonrpc":"2.0","id":1,"method":"perseverance_getHead","params":{}}'
    request = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"validator exited with {child.returncode}")
        try:
            with urllib.request.urlopen(request, timeout=1) as reply:
                head = json.load(reply).get("result")
            if head is not None:
                if head["genesis_id"] != genesis or head["authority_id"] != authority:
                    raise RuntimeError("unexpected node responded on the selected loopback port")
                return head
        except (urllib.error.URLError, TimeoutError):
            pass
        time.sleep(0.1)
    raise TimeoutError("wallet RPC did not become ready")


def provision(suite, source, pv, binaries, scratch, capture):
    account = source / "protocol/cairo/pq-account/artifacts/account.sierra.json"
    placeholder = build(suite, "0" * 96, scratch / "example")
    address = subprocess.check_output([placeholder, "fixture-address", account], text=True).strip()
    allocation = {
        "native_accounts": [{"salt": "0x0", "public_key": PUBLIC_ACCOUNT}],
        "native_balances": [{"address": address, "low": (1 << 64) - 1, "high": 1}],
    }
    network = provision_network(suite, source, pv, binaries, scratch, allocation, capture=capture)
    return network, account, address


def provision_network(suite, source, pv, binaries, scratch, allocation, *, capture=False):
    public = scratch / "inputs"
    public.mkdir()
    namespace = hashlib.sha256(b"starknet-zig PSTC v1 conformance").digest() if capture else os.urandom(32)
    (public / "network.bin").write_bytes(namespace)
    (public / "validators.bin").write_bytes(
        (source / "protocol/commitments/vectors/perseverance/validators.bin").read_bytes()
    )
    (public / "voters.json").write_text(json.dumps(
        [{"public_key": VOTER_PUBLIC, "voting_power": 1, "fee_address": "0"}]
    ))
    empty = dict.fromkeys(
        ("storage_diffs", "nonces", "deployed_contracts", "replaced_classes",
         "declared_classes", "old_declared_contracts", "migrated_compiled_classes"), []
    )
    (public / "allocation.json").write_text(json.dumps({
        "state_diff": empty,
        "classes": [],
        **allocation,
    }))
    config = (source / "configs/node/presets/devnet.yaml").read_text()
    (public / "chain.yaml").write_text(config + """
candidate_rules_from: 1
candidate_protocol_limits: {max_txs: 16, max_payload_bytes: 8388608, max_class_bytes: 4194304, max_bytecode_size: 1048576}
validator_l1_quote: {l1_gas_price: 128, l1_data_gas_price: 128, strk_per_eth_value: 1, strk_per_eth_decimals: 0}
""")
    out = scratch / "out"
    subprocess.run(
        [pv, "native-init", "--suite", suite, "--bin-dir", binaries, "--inputs", public, "--output", out],
        check=True, timeout=60, stdout=subprocess.DEVNULL,
    )
    return out / "network"


@contextmanager
def validator(node, network, scratch, bundle, genesis, authority):
    seat = scratch / "voter.key"
    seat.touch(mode=0o600)
    seat.write_text(VOTER_KEY)
    wallet_port, peer_port = port(), port()
    while wallet_port == peer_port:
        peer_port = port()
    url = f"http://127.0.0.1:{wallet_port}"
    log_path = scratch / "validator.log"
    environment = None if bundle is None else dict(os.environ, PERSEVERANCE_OX_LARGE_V3_DIR=str(bundle))
    with log_path.open("wb") as log:
        child = subprocess.Popen(
            [node, "native-execution", "--genesis-dir", "frames", "--genesis-id", genesis,
             "--chain-config", "chain.yaml", "--db", "store", "validator",
             "--consensus-genesis", "frames/consensus-genesis.bin", "--consensus-genesis-id", authority,
             "--key", seat, "--listen", f"/ip4/127.0.0.1/tcp/{peer_port}",
             "--wallet-rpc", f"127.0.0.1:{wallet_port}", "--fresh-start-height", "1"],
            cwd=network, env=environment, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            yield url, ready(child, url, genesis, authority)
        except Exception:
            print(log_path.read_text(errors="replace")[-12000:], flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def run(suite, source, pv, binaries, bundle, capture, capture_class, capture_certificate, binding):
    node = binaries / f"perseverance-node-{suite}"
    with node.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    print(f"{suite} node_sha256={digest}", flush=True)
    with tempfile.TemporaryDirectory(prefix=f"starknet-zig-{suite}-") as temp:
        scratch = Path(temp)
        network, account, address = provision(suite, source, pv, binaries, scratch, capture)
        pins = json.loads((network / "pins.json").read_text())
        genesis, authority = pins["genesis_id"], pins["authority_id"]
        example = build(suite, genesis, scratch / "example")
        with validator(node, network, scratch, bundle, genesis, authority) as (url, head):
            subprocess.run([example, "head", url, authority], check=True, timeout=30)
            proof = scratch / "genesis.pstc"
            token, slot = subprocess.check_output(
                [example, "fixture-genesis-proof", url, authority, address, proof], timeout=30, text=True
            ).split()
            verified = json.loads(subprocess.check_output(
                [node, "native-verify", "--genesis-dir", "frames", "--genesis-id", genesis,
                 "--height", "0", "--decided", genesis, "storage", proof, token, slot],
                cwd=network, timeout=15, text=True,
            ))
            if len(verified["entries"]) != 1 or int(verified["entries"][0]["value"], 16) != (1 << 64) - 1:
                raise RuntimeError("genesis proof did not establish the funded account balance")
            print(f"{suite} verified genesis balance and nonce, with tamper rejection", flush=True)
            if binding == "ts":
                subprocess.run(
                    ["node", ROOT / "bindings/ts/test/live.mjs", "genesis", suite, url, genesis,
                     authority, address, head["state"]], check=True, timeout=45,
                )
            if capture:
                record = {
                    "genesis": genesis, "height": 0, "root": head["state"], "owner": token,
                    "slot": slot, "value": verified["entries"][0]["value"],
                    "proof": proof.read_bytes().hex(), "node_sha256": digest,
                }
                with (capture / f"{suite}.json").open("x") as output:
                    json.dump(record, output, indent=2, sort_keys=True)
                    output.write("\n")
                capture_nonce(capture, suite, node, network, scratch, url, head, address, digest)
            if bundle is not None:
                counter_proof = scratch / "counter.pstc"
                counter_package = scratch / "counter.package"
                class_proof = scratch / "class.pstc"
                artifacts = ROOT / "contracts/artifacts"
                sierra_file = artifacts / f"counter-{suite}.json"
                casm_file = artifacts / f"counter-{suite}.casm"
                arguments = [
                    account, sierra_file, casm_file, counter_proof, counter_package, class_proof,
                ]
                if binding == "ts":
                    command = [
                        "node", ROOT / "bindings/ts/test/live.mjs", "counter", suite, url, genesis,
                        authority, address, *arguments, network / "frames/genesis.bin",
                        network / "frames/consensus-genesis.bin",
                    ]
                else:
                    subprocess.run([example, "fixture-transfer", url, authority, account], check=True, timeout=90)
                    command = [example, "fixture-counter", url, authority, *arguments]
                height, decision, address, slot, class_id, compiled_id = subprocess.check_output(
                    command, timeout=360, text=True,
                ).split()
                verify = [node, "native-verify", "--genesis-dir", "frames", "--genesis-id", genesis,
                          "--height", height, "--decided", decision, "--package", counter_package]
                receipt = json.loads(subprocess.check_output(
                    [*verify, "storage", counter_proof, address, slot], cwd=network, timeout=15, text=True,
                ))
                if len(receipt["entries"]) != 1 or int(receipt["entries"][0]["value"], 16) != 17:
                    raise RuntimeError("counter witness did not establish a value of 17 after revert")
                class_check = json.loads(subprocess.check_output(
                    [*verify, "class-input", class_proof, class_id, sierra_file, casm_file],
                    cwd=network, timeout=15, text=True,
                ))
                if class_check["class"] != class_id or class_check["state"] != receipt["state"]:
                    raise RuntimeError("unexpected class witness checkpoint")
                frames = [network / "frames/genesis.bin", network / "frames/consensus-genesis.bin"]
                certified_client = (
                    ["node", ROOT / "bindings/ts/test/live.mjs", "certified-head", suite, url, genesis, authority, f"0x{address}"]
                    if binding == "ts" else [example, "fixture-certified-head", url, authority]
                )
                certified = subprocess.check_output(
                    [*certified_client, *frames, f"0x{address}", f"0x{slot}"], timeout=45, text=True,
                ).split()
                if certified != [height, decision, receipt["state"]]:
                    raise RuntimeError("SDK disagrees with the independently verified checkpoint")
                if capture_certificate:
                    capture_certified(capture_certificate, suite, network, scratch, url, verify,
                                      genesis, authority, int(height), decision, receipt["state"], counter_package, digest)
                if capture_class:
                    record = {
                        "genesis": genesis, "height": int(height), "root": class_check["state"],
                        "source_id": class_id, "compiled_id": compiled_id, "address": address,
                        "class_proof": class_proof.read_bytes().hex(), "node_sha256": digest,
                    }
                    with (capture_class / f"class-{suite}.json").open("x") as output:
                        json.dump(record, output, indent=2, sort_keys=True)
                        output.write("\n")
                print(f"{suite} verified the counter's certified checkpoint, storage and class after declare, deploy, invoke and revert", flush=True)


def capture_certified(capture, suite, network, scratch, url, verify, genesis, authority,
                      height, decision, state, package, node_digest):
    request = urllib.request.Request(url, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "perseverance_getCertificate",
        "params": {"height": height, "value": decision, "authority": authority},
    }).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        certificate = json.load(response)["result"]
    certificate_path = scratch / "certificate.bin"
    certificate_path.write_bytes(bytes.fromhex(certificate))
    consensus_genesis = network / "frames/consensus-genesis.bin"
    verified = json.loads(subprocess.check_output([
        *verify, "certificate", "--consensus-genesis-id", authority, "chain.yaml", consensus_genesis, certificate_path,
    ], cwd=network, timeout=15, text=True))
    if (verified["height"], verified["value"], verified["state"], verified["certified_by"]) != (height, decision, state, authority):
        raise RuntimeError("independent verifier reported a different certified checkpoint")
    with (capture / f"certificate-{suite}.json").open("x") as output:
        json.dump({
            "genesis": genesis, "authority": authority, "height": height, "decision": decision, "root": state,
            "native_genesis": (network / "frames/genesis.bin").read_bytes().hex(),
            "consensus_genesis": consensus_genesis.read_bytes().hex(),
            "certificate": certificate, "package": package.read_bytes().hex(), "node_sha256": node_digest,
        }, output, indent=2, sort_keys=True)
        output.write("\n")


def capture_nonce(capture, suite, node, network, scratch, url, head, address, digest):
    owner = address.removeprefix("0x")
    slot = "00" * 32
    genesis = head["genesis_id"]
    request = urllib.request.Request(url, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "perseverance_getStateProof",
        "params": {"height": 0, "value": genesis, "query": {"storage": owner}, "keys": [slot]},
    }).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        witness = json.load(response)["result"]
    proof = scratch / "nonce.pstc"
    proof.write_bytes(bytes.fromhex(witness))
    verified = json.loads(subprocess.check_output(
        [node, "native-verify", "--genesis-dir", "frames", "--genesis-id", genesis,
         "--height", "0", "--decided", genesis, "storage", proof, owner, slot],
        cwd=network, timeout=15, text=True,
    ))
    if int(verified["contract"]["nonce"], 16) != 0 or verified["state"] != head["state"]:
        raise RuntimeError("genesis witness did not establish the account nonce")
    with (capture / f"nonce-{suite}.json").open("x") as output:
        json.dump({"genesis": genesis, "root": verified["state"], "owner": owner,
                   "nonce": verified["contract"]["nonce"], "proof": witness, "node_sha256": digest},
                  output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--genesis-only", action="store_true", help="run head and storage proof checks only")
    parser.add_argument("--capture-genesis", type=Path, help="record proof vectors in a new directory")
    parser.add_argument("--capture-class", type=Path, help="record verified counter class witnesses in a new directory")
    parser.add_argument("--capture-certificate", type=Path, help="record independently verified certificates in a new directory")
    parser.add_argument("--binding", choices=("zig", "ts"), default="zig", help="choose the transaction client")
    parser.add_argument("--suite", choices=("blake2s", "blake3"), help="exercise a single suite")
    args = parser.parse_args()
    if args.capture_genesis:
        if not args.genesis_only:
            parser.error("--capture-genesis requires --genesis-only")
        args.capture_genesis.mkdir()
    if args.capture_class:
        if args.genesis_only:
            parser.error("--capture-class requires the live counter flow")
        args.capture_class.mkdir()
    if args.capture_certificate:
        if args.genesis_only:
            parser.error("--capture-certificate requires the live counter flow")
        args.capture_certificate.mkdir()
    source = Path(os.environ["PERSEVERANCE_SOURCE"]).resolve()
    binaries = Path(os.environ["PERSEVERANCE_BIN_DIR"]).resolve()
    pv = Path(os.environ["PV"]).resolve()
    bundle = None
    if not args.genesis_only:
        location = os.environ.get("PERSEVERANCE_OX_LARGE_V3_DIR")
        if not location or not (Path(location) / "audit").is_file():
            parser.error("transaction coverage requires PERSEVERANCE_OX_LARGE_V3_DIR with the node's qualified bundle")
        bundle = Path(location).resolve()
        with (bundle / "audit").open("rb") as runtime:
            print(f"oxcairo_audit_sha3_384={hashlib.file_digest(runtime, 'sha3_384').hexdigest()}", flush=True)
    for suite in ((args.suite,) if args.suite else ("blake2s", "blake3")):
        run(suite, source, pv, binaries, bundle, args.capture_genesis, args.capture_class, args.capture_certificate, args.binding)
