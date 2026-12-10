#!/usr/bin/env python3
"""Freeze P-384 RFC 6979, ACVP, CAVP, and OpenSSL checked prehash vectors."""

import hashlib
import hmac
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


OUT = Path(__file__).resolve().parent
OID = bytes.fromhex("06052b81040022")
ORDER = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
    "581A0DB248B0A77AECEC196ACCC52973",
    16,
)


def parse_rfc(rfc):
    appendix = rfc.split("curve: NIST P-384", 1)[1].split("curve: NIST P-521", 1)[0]

    def field(section, name):
        match = re.search(rf"^   {name} = ([0-9A-F]+)\n +([0-9A-F]+)$", section, re.M)
        value = bytes.fromhex("".join(match.groups()))
        assert len(value) == 48
        return value

    secret = field(appendix, "x")
    public = b"\x04" + field(appendix, "Ux") + field(appendix, "Uy")
    for i, message in enumerate((b"sample", b"test"), 1):
        marker = f'With SHA-384, message = "{message.decode()}":'
        block = appendix.split(marker, 1)[1].split("With SHA-512", 1)[0]
        yield i, secret, public, field(block, "r") + field(block, "s"), message


def parse_acvp(acvp):
    for group in acvp["testGroups"]:
        if group["curve"] != "P-384" or group["hashAlg"] != "SHA2-384" or "conformance" in group:
            continue
        secret = bytes.fromhex(group["d"])
        public = bytes.fromhex("04" + group["qx"] + group["qy"])
        for case in group["tests"]:
            signature = bytes.fromhex(case["r"] + case["s"])
            yield case["tcId"], secret, public, signature, bytes.fromhex(case["message"])


def parse_cavp(archive):
    with ZipFile(archive) as vectors:
        contents = vectors.read("186-4ecdsatestvectors/SigVer.rsp").decode("ascii")
    group = contents.split("[P-384,SHA-384]", 1)[1].split("[", 1)[0].strip()
    for record in re.split(r"\r?\n\r?\n", group):
        fields = dict(line.split(" = ", 1) for line in record.splitlines())
        public = bytes.fromhex("04" + fields["Qx"].zfill(96) + fields["Qy"].zfill(96))
        signature = bytes.fromhex(fields["R"].zfill(96) + fields["S"].zfill(96))
        yield fields["Result"].startswith("P"), public, signature, bytes.fromhex(fields["Msg"])


def tlv(tag, data):
    assert len(data) < 128
    return bytes([tag, len(data)]) + data


def public_der(secret):
    private = tlv(0x30, b"\x02\x01\x01" + tlv(0x04, secret) + tlv(0xA0, OID))
    result = subprocess.run(
        ["openssl", "ec", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=private, check=True, capture_output=True,
    ).stdout
    assert result[-97] == 0x04
    return result


def verify_openssl(public, digest, signature):
    def integer(encoded):
        value = encoded.lstrip(b"\x00") or b"\x00"
        return tlv(0x02, (b"\x00" if value[0] & 0x80 else b"") + value)

    with TemporaryDirectory() as scratch:
        directory = Path(scratch)
        (directory / "key.der").write_bytes(public)
        (directory / "signature.der").write_bytes(tlv(0x30, integer(signature[:48]) + integer(signature[48:])))
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(directory / "key.der"),
             "-keyform", "DER", "-sigfile", str(directory / "signature.der"), "-pkeyopt", "digest:sha384"],
            input=digest, check=True, capture_output=True,
        )


def edge_cases(secret):
    def encode(value):
        return value.to_bytes(48, "big")

    def mac(key, data):
        return hmac.digest(key, data, "sha384")

    digest = hashlib.sha384(b"sample").digest()
    entropy = bytes(range(48))
    h = int.from_bytes(digest, "big") % ORDER
    extra = secret + encode(h) + entropy
    key, state = bytes(48), b"\x01" * 48
    for tag in (b"\x00", b"\x01"):
        key = mac(key, state + tag + extra)
        state = mac(key, state)
    nonce = mac(key, state)
    k = int.from_bytes(nonce, "big")
    assert 0 < k < ORDER
    r = int.from_bytes(public_der(nonce)[-96:-48], "big") % ORDER
    s = (h + r * int.from_bytes(secret, "big")) * pow(k, -1, ORDER) % ORDER
    hedged = encode(r) + encode(s)
    verify_openssl(public_der(secret), digest, hedged)

    # With d = k = 1 and a zero reduced digest, (r, s) = (G.x, G.x).
    generator = public_der(encode(1))
    zero_signature = generator[-96:-48] * 2
    verify_openssl(generator, bytes(48), zero_signature)
    verify_openssl(generator, encode(ORDER), zero_signature)
    return secret + digest + entropy + hedged + generator[-97:] + zero_signature


def main():
    rfc, acvp, cavp = sys.argv[1:]
    rfc_cases = list(parse_rfc(Path(rfc).read_text()))
    det_cases = rfc_cases + list(parse_acvp(json.loads(Path(acvp).read_text())))
    assert len(det_cases) == 13
    (OUT / "deterministic.kat").write_bytes(
        b"".join(struct.pack(">HH", ident, len(msg)) + secret + public + sig + msg
                 for ident, secret, public, sig, msg in det_cases)
    )
    ver_cases = list(parse_cavp(cavp))
    assert len(ver_cases) == 15 and 0 < sum(case[0] for case in ver_cases) < 15
    (OUT / "verify.kat").write_bytes(
        b"".join(struct.pack(">BH", valid, len(msg)) + public + sig + msg
                 for valid, public, sig, msg in ver_cases)
    )
    (OUT / "edge.kat").write_bytes(edge_cases(rfc_cases[0][1]))


if __name__ == "__main__":
    main()
