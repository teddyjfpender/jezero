#!/usr/bin/env python3
"""Generate the Eliza named-row projection and independent native cell fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def generate(upstream, output):
    migration = upstream / "apps/wallet/perseverance/migration"
    artifact = upstream / "tests/execution/fixtures/blakenet-oz-erc20/artifacts"
    sys.path.insert(0, str(migration))
    import layout
    import translate

    snapshot = migration / "data/eliza-scan-input.json"
    scan = translate.Scan(snapshot)
    source = translate.mainnet_state(scan)
    assert not translate.check_against_scan(scan, source)
    rows = {}

    def add(member, keys, slots):
        base = layout.member_by_name(scan.layout, member)["base"]
        for offset, slot in enumerate(slots):
            assert slot not in rows
            role = "felt" if member in ("ERC20_name", "ERC20_symbol") else ("u256.low", "u256.high")[offset]
            row = {"c": hex(scan.address), "s": hex(slot), "b": base, "n": member,
                   "p": [{"k": hex(key), "t": "addr"} for key in keys],
                   "o": offset, "r": role, "m": "scan-input"}
            rows[slot] = row

    for field in ("ERC20_name", "ERC20_symbol"):
        _, slots = scan.text(field)
        assert len(slots) == 1
        add(field, [], slots)
    supply = layout.member_by_name(scan.layout, "ERC20_total_supply")
    add("ERC20_total_supply", [], layout.scalar_cells(supply))
    holders, allowances, _ = scan.candidates()
    for member, groups in (("ERC20_balances", [(holder,) for holder in holders]), ("ERC20_allowances", allowances)):
        spec = layout.member_by_name(scan.layout, member)
        for keys in groups:
            add(member, keys, layout.map_cells(spec, keys))
    assert set(rows) == set(scan.storage) == set(source["cells"])

    encoded_rows = "".join(json.dumps(row, separators=(",", ":")) + "\n" for _, row in sorted(rows.items())).encode()
    expected = {"snapshot_sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                "rows_sha256": hashlib.sha256(encoded_rows).hexdigest(),
                "block": scan.block, "source_contract": hex(scan.address), "suites": {}}
    for suite, filename in (("blake2s", "Blake2s.sierra.json"), ("blake3", "Blake3.sierra.json")):
        run = translate.pipeline(snapshot, migration / "data/eliza-udc-event.json", artifact / filename, suite)
        assert not run["problems"]
        address_map = translate.map_entries(run["map"])
        expected["suites"][suite] = {
            "target_contract": hex(address_map.pop(scan.address)),
            "address_map": [{'old': hex(old), 'new': hex(new)} for old, new in sorted(address_map.items())],
            "cells": [{'slot': hex(slot), 'value': hex(cell["value"])} for slot, cell in sorted(run["native"]["cells"].items())],
        }

    output.mkdir(parents=True, exist_ok=True)
    (output / "eliza-scan-input.json").write_bytes(snapshot.read_bytes())
    (output / "eliza-rows.jsonl").write_bytes(encoded_rows)
    (output / "eliza-expected.json").write_text(json.dumps(expected, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    generate(args.upstream.resolve(), args.out)
