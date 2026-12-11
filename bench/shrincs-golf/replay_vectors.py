#!/usr/bin/env python3
"""Generate public fixtures from the promoted RV64 images with an experimental HASH oracle."""
import argparse
from collections import Counter
from dataclasses import dataclass, asdict
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV64, UC_HOOK_INTR, UC_HOOK_CODE
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.riscv_const import (
    UC_RISCV_REG_A0,
    UC_RISCV_REG_A1,
    UC_RISCV_REG_A2,
    UC_RISCV_REG_SP,
    UC_RISCV_REG_T0,
)

from export_images import REVISION

RAM_BYTES = 1 << 24
ROM_ALIAS = 1 << 30
START = 0x1000
PK_SIZE = 16
SIGNATURE_SIZE = 2758
PK_OFFSET, MESSAGE_OFFSET, SIGNATURE_OFFSET = 32, 48, 80
VERIFY_MAX_CYCLES = 551600
VERIFY_MAX_COMPRESSIONS = 2262
ORACLES = {
    "sha256": (hashlib.sha256, "SHA-256 full input bytes; experimental"),
    "blake2s": (hashlib.blake2s, "BLAKE2s-256 full input bytes; experimental"),
}


@dataclass
class Result:
    exit_code: int | None = None
    compressions: int = 0
    hash_calls: int = 0
    rv64_instructions: int = 0
    model_cycles: int = 0


def read_images(folder):
    manifest = json.loads((folder / "images.json").read_text(encoding="utf-8"))
    if manifest["sourceCommit"] != REVISION:
        raise ValueError(f"expected extracted images at {REVISION}")
    images = {}
    for program in ("keygen", "sign", "verify"):
        parts = []
        for part in ("code", "data"):
            entry = manifest["programs"][program][part]
            image = (folder / f"{program}_{part}.bin").read_bytes()
            if len(image) != entry["size"] or hashlib.sha256(image).hexdigest() != entry["sha256"]:
                raise ValueError(f"{program} {part} does not match the extracted image manifest")
            parts.append(image)
        images[program] = tuple(parts)
    return images


def run(images, program, inputs, output=None, *, hash_input):
    rom, data = images[program]
    code_words = tuple(word for (word,) in struct.iter_unpack("<I", rom))
    sp = (RAM_BYTES - len(data)) & ~15

    # The challenge has distinct instruction and data address spaces. The pinned
    # images never use AUIPC or computed jumps other than jalr x0, 0(ra).
    # Translate the instruction base so every call and its return move together.
    for word in code_words:
        if word & 0x7f == 0x17 or (word & 0x7f == 0x67 and word != 0x8067):
            raise ValueError("unexpected PC-dependent instruction")
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64)
    vm.mem_map(0, RAM_BYTES, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(ROM_ALIAS + START, (len(rom) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(ROM_ALIAS + START, rom)
    vm.mem_write(sp, data)
    for offset, value in inputs:
        vm.mem_write(offset, value)
    vm.reg_write(UC_RISCV_REG_SP, sp)

    result = Result()
    hash_sizes = Counter()

    def syscall(core, interrupt, _):
        if interrupt != 8:
            raise ValueError(f"unexpected RISC-V exception {interrupt}")
        t0 = core.reg_read(UC_RISCV_REG_T0)
        a0 = core.reg_read(UC_RISCV_REG_A0)
        if t0 == 1:
            result.exit_code = a0
            core.emu_stop()
            return
        if t0 != 0:
            raise ValueError(f"unknown syscall {t0}")
        length = core.reg_read(UC_RISCV_REG_A1)
        dest = core.reg_read(UC_RISCV_REG_A2)
        if a0 % 8 or dest % 8 or not length or length % 64:
            raise ValueError("unaligned HASH inputs")
        if a0 + length > RAM_BYTES or dest + 32 > RAM_BYTES:
            raise ValueError("HASH buffer out of bounds")
        message = core.mem_read(a0, length)
        core.mem_write(dest, hash_input(message).digest())
        result.hash_calls += 1
        result.compressions += length // 64
        result.model_cycles += 130 * (length // 64)
        hash_sizes[length] += 1

    def count_instruction(_, address, size, __):
        offset = address - ROM_ALIAS - START
        if size != 4 or offset < 0 or offset >= len(rom) or offset % 4:
            raise ValueError("instruction fetch outside the RV64IM code")
        word = code_words[offset // 4]
        result.rv64_instructions += 1
        if word == 0x73:
            if vm.reg_read(UC_RISCV_REG_T0) != 0:
                result.model_cycles += 1
        elif word & 0xfe00007f in (0x02000033, 0x0200003b):
            result.model_cycles += 4
        else:
            result.model_cycles += 1
        if result.rv64_instructions > VERIFY_MAX_CYCLES:
            raise ValueError("verification exceeded instruction ceiling")

    vm.hook_add(UC_HOOK_INTR, syscall)
    if program == "verify":
        vm.hook_add(UC_HOOK_CODE, count_instruction)
    vm.emu_start(ROM_ALIAS + START, ROM_ALIAS + START + len(rom), timeout=90_000_000)
    if result.exit_code is None:
        raise ValueError(f"{program} did not halt")
    if program == "verify" and (result.model_cycles > VERIFY_MAX_CYCLES
                                or result.compressions > VERIFY_MAX_COMPRESSIONS):
        raise ValueError(f"verification budget exceeded: {result}")
    extraction = bytes(vm.mem_read(*output)) if output and result.exit_code == 0 else None
    return result, extraction, hash_sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--oracle", choices=ORACLES, default="sha256",
                        help="HASH oracle over the full input bytes (default: sha256)")
    parser.add_argument("--message", type=bytes.fromhex, default=bytes(range(32)),
                        help="32 digest bytes in hexadecimal")
    parser.add_argument("--public-test-seed", type=bytes.fromhex, default=bytes(range(32)),
                        help="32 seed bytes in hexadecimal, written into the public fixture")
    args = parser.parse_args()
    if len(args.message) != 32:
        parser.error("expected a 32-byte message")
    if len(args.public_test_seed) != 32:
        parser.error("expected a 32-byte public test seed")
    images = read_images(args.images)
    hash_input, oracle_name = ORACLES[args.oracle]
    secret = args.public_test_seed
    message = args.message
    kg, public_key, _ = run(images, "keygen", [(0, secret)], (PK_OFFSET, PK_SIZE),
                            hash_input=hash_input)
    if kg.exit_code != 0:
        raise ValueError("keygen rejected the reproducible seed")
    print("keygen", public_key.hex(), kg.hash_calls, "hash calls", flush=True)
    sign, signature, _ = run(images, "sign",
                             [(0, secret), (MESSAGE_OFFSET, message)],
                             (SIGNATURE_OFFSET, SIGNATURE_SIZE), hash_input=hash_input)
    if sign.exit_code != 0:
        raise ValueError("sign rejected the reproducible seed and message")
    print("sign", hashlib.sha256(signature).hexdigest(), sign.hash_calls, "hash calls", flush=True)

    def flip_first_byte(data):
        return bytes([data[0] ^ 1]) + data[1:]

    def check(m, pk, sig):
        verify, _, lengths = run(images, "verify",
                                 [(PK_OFFSET, pk), (MESSAGE_OFFSET, m), (SIGNATURE_OFFSET, sig)],
                                 hash_input=hash_input)
        return verify, lengths

    good, lengths = check(message, public_key, signature)
    bad_message, _ = check(flip_first_byte(message), public_key, signature)
    bad_key, _ = check(message, flip_first_byte(public_key), signature)
    bad_signature, _ = check(message, public_key, flip_first_byte(signature))
    if good.exit_code != 0 or any(
        bad.exit_code == 0 for bad in (bad_message, bad_key, bad_signature)
    ):
        raise ValueError("verification disagreed with the expected verdict")
    print("verify", good, sorted(lengths.items()))
    print("altered message/key/signature", bad_message, bad_key, bad_signature)

    receipt = {
        "oracle": oracle_name,
        "secretKey": secret.hex(),
        "message": message.hex(),
        "publicKey": public_key.hex(),
        "signature": signature.hex(),
        "keygenHashCalls": kg.hash_calls,
        "signHashCalls": sign.hash_calls,
        "verify": asdict(good),
        "verifyHashInputBytesHistogram": dict(sorted(lengths.items())),
        "alteredMessage": asdict(bad_message),
        "alteredPublicKey": asdict(bad_key),
        "alteredSignature": asdict(bad_signature),
    }
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
