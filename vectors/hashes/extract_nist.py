#!/usr/bin/env python3
"""Extract representative byte-oriented rows from the three NIST CAVP archives."""
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile

selected_octets = {0, 1, 7, 31, 55, 56, 63, 64, 65, 71, 72, 103, 104, 111, 112, 127, 128, 135, 136, 144, 168, 255}
pattern = re.compile(r"(?m)^Len = (\d+)\nMsg = ([a-f0-9]+)\n(?:MD|Output) = ([a-f0-9]+)$")


def cases(folder, archive, algorithms):
    selected = {}
    with ZipFile(folder / archive) as zip_file:
        for algorithm in algorithms:
            vectors = []
            for length in ("Short", "Long"):
                suffix = f"{algorithm}{length}Msg.rsp"
                path = next(name for name in zip_file.namelist() if name.endswith(suffix))
                text = zip_file.read(path).decode("ascii").replace("\r\n", "\n")
                records = pattern.findall(text)
                if length == "Short":
                    records = [record for record in records if int(record[0]) // 8 in selected_octets]
                else:
                    records = records[:2]
                vectors.extend(
                    {"input": message if int(bits) else "", "output": digest}
                    for bits, message, digest in records
                )
            selected[algorithm] = vectors
    return selected


root = Path(sys.argv[1])
vectors = {
    **cases(root, "sha2.zip", ["SHA224", "SHA256", "SHA384", "SHA512"]),
    **cases(root, "sha3.zip", ["SHA3_256", "SHA3_384", "SHA3_512"]),
    **cases(root, "shake.zip", ["SHAKE128", "SHAKE256"]),
}
print(json.dumps(vectors, indent=2))
