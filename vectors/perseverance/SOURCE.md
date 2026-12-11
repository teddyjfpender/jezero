# Perseverance PVID v1 vectors

Origin is starknet-innovation/perseverance at
`5343a76c2c725b664b13525823ddb5e19190141b`. The license is Apache-2.0.
See the accompanying LICENSE.

- `identifiers.json` copies `protocol/commitments/perseverance-identifiers/tests/vectors.json`.
  From the upstream root, run
  `uv run --with blake3==1.0.8 apps/wallet/perseverance/tests/generate_vectors.py`.
- `blake2s-p256-invoke.hex` and `blake3-p256-invoke.hex` copy the files of the
  same names under `protocol/commitments/vectors/perseverance/`. The input
  and independent encoder are in `apps/wallet/perseverance/tests/p256_vectors.py`.
  To regenerate, substitute `print(suite, envelope.hex())` for the fixture
  assertion, then run that script from its original location with
  `uv run --with blake3==1.0.8 --with cryptography==46.0.3`.
- `declare.json` copies
  `protocol/commitments/vectors/perseverance/blakenet-declare-vectors.json`.
  Restore the reference with
  `git show 5343a76c2:protocol/commitments/vectors/perseverance/blakenet-declare-vectors.json`.
  The independent signature and encoding check is
  `apps/wallet/perseverance/tests/falcon_native.py`.
- `falcon-native.json` contains full-width PVID digests, the account public key and
  BLAKE2s hint signatures for transactions on both Blakenet suites. Restore it with
  `git -C ../perseverance show 5343a76c2:protocol/commitments/vectors/perseverance/falcon-native-vectors.json`.
  The same independent signature check covers these vectors.
- `pedersen-probe.json` and `poseidon-probe.json` copy
  `tests/execution/fixtures/blakenet-admission/artifacts/{PedersenProbe,PoseidonProbe}.json`.
  In that fixture workspace run `scarb build` using Scarb 2.19.0, then flatten each
  output with `jq -c 'del(.sierra_program_debug_info) | .abi |= tojson'`.
- The TypeScript fee-token balance adapter pins the role-1 digest of the exact
  default artifacts `protocol/cairo/pq-token/artifacts/{blake2s,blake3}-token.sierra.json`.
  Compute each pin from the upstream root with the wallet's independent encoder.

  ```sh
  uv run --with blake3==1.0.8 python - <<'PY'
  from pathlib import Path
  from apps.wallet.perseverance.sdk import class_id
  for suite in ("blake2s", "blake3"):
      artifact = Path(f"protocol/cairo/pq-token/artifacts/{suite}-token.sierra.json")
      print(suite, class_id(suite, artifact.read_bytes()).hex())
  PY
  ```

- `pstc/{blake2s,blake3}.json` were captured from fresh fixed-suite validators
  made from the source contract above. Each fixture records the exact
  executable digest and the trusted checkpoint metadata. Perseverance's
  `native-verify` independently checked the witness for the funded genesis
  balance of the public development account. Regenerate through
  `python3 devnets/blakenet/run.py --genesis-only --capture-genesis <new-directory>`
  with the environment in the [harness README](../../devnets/blakenet/README.md).
  The same command captures `pstc/nonce-{blake2s,blake3}.json`. These witnesses
  cover the deployed public development account at the zero slot. The upstream
  native verifier checked the account's nonce against the genesis root.
- `classes/class-{blake2s,blake3}.json` were captured from strict scratch
  validators at the counter's final block. The validators used the rebuilt
  OxCairo pin documented in the harness. Each proof was checked with
  Perseverance's `native-verify class-input` against the exact counter Sierra
  and CASM in `contracts/artifacts`. Run
  `python3 devnets/blakenet/run.py --capture-class <new-directory>` to regenerate.
  The genesis, checkpoint and witness bytes vary between runs.
- `certificates/certificate-{blake2s,blake3}.json` records the signed final
  counter block on each scratch validator and the exact package, genesis
  frames and node SHA-256. Perseverance's `native-verify certificate`
  independently verified the decision and state root with the supplied pins.
  Follow the harness README for the rebuilt runtime pin, then run
  `python3 devnets/blakenet/run.py --capture-certificate <new-directory>`.
  Network namespaces and decided bytes vary between runs.
