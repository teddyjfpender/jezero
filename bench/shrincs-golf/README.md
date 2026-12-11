# SHRINCS Golf replay

The exporter reads the promoted Lean image declarations from a pinned local
checkout. Unicorn independently executes those same RV64 images for a public
key-generation, signing, and verification fixture. The replay uses
experimental SHA-256 as the contest's HASH oracle.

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
```

After setup the replay runs offline. Add `--message` with the 64 hexadecimal
digits of a digest in byte order to generate a disposable signature over a
specific digest. Add `--public-test-seed` with 64 hexadecimal digits to change
the seed. Both flags accept hexadecimal without a `0x` prefix. The receipt
publishes the seed alongside the key and signature, so use public test seeds.

The [direct Cairo account](../../contracts/shrincs_golf/README.md) uses the frozen
signatures to check agreement with the original verifier. The cycle totals count
the competition's RV64 instruction and HASH charges.
Cairo gas and physical hardware timings require their own measurements.
[Fixture provenance](../../vectors/shrincs-golf/SOURCE.md).
