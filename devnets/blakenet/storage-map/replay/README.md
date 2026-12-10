# Compact BLAKE2s map replay

This isolated Cairo audit checks the storage effect of the exact
[compact BLAKE2s map](../compact-blake2s.cairo). It hashes the full 19,664-byte
CASM as PVID role 2 inside Cairo and matches the pinned executable ID. It
then hashes the caller's 32-byte encoded `u32` key and the member
`KeyedMap.values` as PVID role 4, masks the digest to 250 bits, and checks the
proposed slot. The value supplied for the call must equal the proposed storage
value. The public statement also identifies the source, selector, target,
storage owner, and proposed prior value. This is a semantic check for one
known executable.

Run with a local Perseverance checkout at
`5343a76c2c725b664b13525823ddb5e19190141b`, `cairo-compile` 0.14.3a3,
and the audit executable from the scratch repin used by the validator probe.
The runner checks its SHA3-384
`a9d969ca28c606d8b11c346051ef7f31bcd63c2f02381b8a90700c0626dd22b18532173c21d99b6df6c399ea36f74bab`.
It uses local paths, no node, and only temporary directories it creates.
Regenerate the compact CASM with Scarb 2.19.0 and the pinned Rust CASM exporter
from the adjacent [fixture instructions](../README.md).
The executable PVID is
`aaf48f74d8078fa3d9ed57088fe81f7c037cffc96198508aba9d8e6629a56e19`.

```sh
export MAP_WORK="$(mktemp -d)"
PYTHONPATH=devnets/blakenet/storage-map python3 -B - <<'PY'
import os
from pathlib import Path
from probe import compile_map

compile_map("blake2s", True, Path(os.environ["PERSEVERANCE_SOURCE"]).resolve(),
            Path(os.environ["MAP_WORK"]) / "contract", os.environ.get("SCARB", "scarb"),
            Path(os.environ["PERSEVERANCE_CASM_EXPORTER"]).resolve())
PY
python3 -B devnets/blakenet/storage-map/replay/check.py \
  --source "$PERSEVERANCE_SOURCE" \
  --compiler "$CAIRO_COMPILE" \
  --audit "$PERSEVERANCE_OX_LARGE_V3_DIR/audit" \
  --casm "$MAP_WORK/contract/KeyedMap.casm"
```

The audit accepted five statements for keys 0, 23, 47, and `2**32 - 1`,
including an overwrite and the maximum canonical felt. The cases used
759,405–759,406 Cairo steps. It rejected 12 variants covering incorrect source,
executable or selector, mutated artifact bytes or size, mismatched owner,
wrong key or slot, key overflow, noncanonical felts, and an incorrect final
value. The independent Python BLAKE2s framing checks the exact two published
role-4 slot vectors.

A strict transaction still needs the authenticated deployed-class opening,
the account signature and calldata binding, the child success/return/gas
relation, the one-write effect join to authenticated prior and next state, and
the existing nonce, fee, and receipt checks. This audit constrains the dynamic
slot and value relation. It executes a Cairo semantic specialization and does
not interpret the compact CASM or its hints. The shipped dispatcher remains
unchanged, so the live strict proof in the parent directory still verifies
rejection and unchanged storage. This fixture covers only BLAKE2s.
