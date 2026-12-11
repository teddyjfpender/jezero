# SHRINCS Golf replay

The exporter reads the promoted Lean image declarations from a pinned local
checkout. Unicorn independently executes those same RV64 images for public
key generation, signing, and verification with an experimental HASH oracle.
The default is SHA-256 over the complete input bytes. Pass `--oracle blake2s`
to use plain, unkeyed BLAKE2s-256 over those same bytes. Use a matching verifier
artifact for each signature because the oracle also determines the public key.

From the Jezero repository root, use Python 3.10 or later and a scratch directory.

```sh
shrincs_scratch=$(mktemp -d)
git clone https://github.com/Layr-Labs/shrincs.golf.git "$shrincs_scratch/upstream"
git -C "$shrincs_scratch/upstream" checkout --detach 721eb1ef768d7a80b1fe85584948f258de0e18c6
python3 -B bench/shrincs-golf/export_images.py "$shrincs_scratch/upstream" "$shrincs_scratch/images"
cmp vectors/shrincs-golf/images.json "$shrincs_scratch/images/images.json"

python3 -m venv "$shrincs_scratch/venv"
"$shrincs_scratch/venv/bin/python" -m pip install unicorn==2.1.4
"$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/replay_vectors.py \
    "$shrincs_scratch/images" "$shrincs_scratch/sha256.json"
cmp vectors/shrincs-golf/sha256.json "$shrincs_scratch/sha256.json"
for fixture in 1:5 3:8; do
    layer=${fixture%:*}
    message=$(printf '%064x' "${fixture#*:}")
    filename="sha256-shallow-layer${layer}.json"
    "$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/replay_vectors.py \
        "$shrincs_scratch/images" "$shrincs_scratch/$filename" --message "$message"
    cmp "vectors/shrincs-golf/$filename" "$shrincs_scratch/$filename"
done
"$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/replay_vectors.py \
    "$shrincs_scratch/images" "$shrincs_scratch/blake2s.json" --oracle blake2s
cmp vectors/shrincs-golf/blake2s.json "$shrincs_scratch/blake2s.json"
```

After setup the replay runs offline. Add `--message` with the 64 hexadecimal
digits of a digest in byte order to generate a disposable signature over a
specific digest. Add `--public-test-seed` with 64 hexadecimal digits to change
the seed. Both flags accept hexadecimal without a `0x` prefix. The receipt
publishes the seed alongside the key and signature, so use public test seeds.

The [direct Cairo account](../../contracts/shrincs_golf/README.md) uses the frozen
signatures to check agreement with the RV64 replay using the selected oracle.
The cycle totals use the competition's RV64 instruction and HASH charge model.
[Fixture provenance](../../vectors/shrincs-golf/SOURCE.md).

## Cairo validation resources

From the repository root, use Python 3.10 or later and the workspace's pinned
Scarb 2.19.0 with its Cairo dependencies in the local cache.

```sh
python3 -B bench/shrincs-golf/measure.py --scarb /path/to/scarb \
    --output /tmp/shrincs-golf-resources.json
```

The runner uses separate temporary build targets for SHA-256 and BLAKE2s-256.
It measures each variant twice, reversing their order in the second pair,
and checks that the resource counts repeat. Each test constructs an account
and calls V3 Invoke validation with a frozen signature. The variants use the
same transaction digest and public test seed, with a separate key and
signature for each oracle. The receipt records the input digests, revision,
toolchain, host and all reported resource counts.

The retained run used Jezero `4974d7e` on an Apple M4 Max with arm64 macOS
15.3.1 and Scarb 2.19.0.

| Oracle | Estimated Cairo test gas | Cairo steps | Memory holes |
| --- | ---: | ---: | ---: |
| SHA-256 | 4,341,498,135 | 3,133,678 | 207,976 |
| BLAKE2s-256 | 63,882,420 | 481,702 | 12,036 |

These counts describe the Cairo test harness, including account construction.
Use the stock Devnet runner below for transaction receipts and validation L2
gas. [Measurement receipt](results/apple-m4-max-macos-arm64.json).

### Before and after chain traversal

Select a clean baseline worktree to interleave each oracle on the same frozen
signature and compiler. The runner checks both fixture digests and repeats
the reference Invoke in baseline, candidate, candidate, baseline order.

```sh
git worktree add --detach /tmp/jezero-shrincs-before 569102a
python3 -B bench/shrincs-golf/measure.py --before /tmp/jezero-shrincs-before \
    --output /tmp/shrincs-before-after.json
```

The first round retains packed nodes between ordinary and absorbing chains
and handles the exceptional guard step before entering the loop. The second
uses field counters for the fixed BLAKE2s chain lengths. The BLAKE2s test went
from 63,882,420 to 62,192,630 estimated gas in the first round and 61,741,650
in the paired final run.

| Oracle | Estimated Cairo test gas before → after | Cairo steps before → after | Memory holes before → after |
| --- | ---: | ---: | ---: |
| SHA-256 | 4,341,498,135 → 4,340,619,415 | 3,133,678 → 3,125,331 | 207,976 → 207,921 |
| BLAKE2s-256 | 63,882,420 → 61,741,650 | 481,702 → 462,027 | 12,036 → 16,439 |

The before and after samples ran with Scarb 2.19.0 on the Apple M4 Max.
BLAKE2s used 3.35% less estimated gas and 4.08% fewer steps with more memory
holes. The optimized class also passed signed DeployAccount and Invoke on
stock Devnet 0.12.0, with 132,840,000 and 132,600,000 validation L2 gas
respectively. Those transactions sign fresh hashes for the optimized class.
[Paired Cairo receipt](results/apple-m4-max-macos-arm64-paired-optimization.json)
and [stock Devnet receipt](results/apple-m4-max-devnet-0.12.0-optimized.json).

## Stock Starknet Devnet smoke

Use the exported images and Python environment above, the workspace's pinned
Scarb 2.19.0 toolchain, Node.js with `JSON.rawJSON`, and a local Starknet Devnet
0.12.0 binary. Build the TypeScript package first.

```sh
npm --prefix bindings/ts ci
npm --prefix bindings/ts run build
"$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/test-live.py \
    --oracle blake2s --images "$shrincs_scratch/images" \
    --scarb /path/to/scarb \
    --devnet /path/to/starknet-devnet --receipt "$shrincs_scratch/blake2s-live.json"
```

The harness builds the selected account in an isolated Scarb target directory.
The BLAKE2s build enables `--features blake2s`. Pass `--artifact-prefix` with the
base path ending in `sdk_shrincs_golf_ShrincsGolfAccount` to reuse matching
prebuilt Sierra and CASM JSON files. The harness launches its own loopback
Devnet on an ephemeral port and removes its temporary directory when it exits.

Jezero's Starknet.js-compatible entry declares the class with a disposable
Stark account, then submits SHRINCS-signed DeployAccount and Invoke V3
transactions. The harness checks both receipts, verifies each signed digest
against its returned transaction hash, and reads back the account public key.
The JSON report includes both validation traces, receipt resources, fees,
transaction hashes, and the source and compiled class hashes. These are stock
Devnet measurements. Strict Perseverance acceptance and public-network
validation limits require separate checks.
