# Pedersen window table provenance

The public affine base and shift points come from
[starknet-curve at 2675b9aa](https://github.com/xJonathanLEI/starknet-rs/blob/2675b9aa9747f2bb0ebb3cd89d4c1d060a068ed6/starknet-curve/src/curve_params.rs),
which is distributed under MIT or Apache-2.0.

From the repository root, regenerate with
`python3 packages/crypto/starknet-hash/assets/generate.py`.
The generator walks the Stark curve over its prime field and checks each
computed point against the curve equation before encoding its Montgomery
coordinates. The Zig Pedersen implementation is checked independently using
the offline vectors under `vectors/starknet`.
