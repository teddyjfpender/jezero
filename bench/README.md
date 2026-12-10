# Crypto baselines

From the repository root, with pinned Zig, Rust, a C compiler, Python 3,
and OpenSSL headers and libraries discoverable through `pkg-config`:

```sh
bench/run --output bench/results/$(uname -m)-local.json
```

The harness builds the workers before timing and excludes process startup,
buffer parsing, key import and warmup. Each fixed-size sample is elapsed
monotonic time over a batch of calls on one thread. The default six rounds
rotate the scenario order and alternate which implementation runs first
within each pair. Each worker warms up with 128 calls and then reports five
samples. The receipt stores raw times, the median of round medians, and the
minimum sample, divided by calls per sample. Machine, compiler, workload and
reference versions are recorded alongside the results. On Linux, use
`--cpu N` to pin each worker with `taskset`.

| Scenario | Workload and reference |
| --- | --- |
| `pedersen`, `poseidon` | Hash the first two field elements from each of 128 public records. Compare against Rust `starknet-crypto` 0.8.1. |
| `pedersen_many8`, `poseidon_many8` | Hash all eight field elements in each record with Starknet's corresponding multi-input construction. |
| `p384_sign_checked` | Sign each of two RFC 6979 SHA-384 digests with freshly generated entropy and verify before returning. Jezero calls its default signer. OpenSSL signs and verifies with reused EVP contexts. |
| `p384_verify` | Alternate the two RFC 6979 public signatures using the same key. The Zig verifier receives parsed scalars and the OpenSSL verifier consumes DER. |

Every hash measurement checks a common checksum of output felts against
the reference. The full hash and signature vectors live in
[`vectors/starknet`](../vectors/starknet/SOURCE.md) and
[`vectors/p384`](../vectors/p384/SOURCE.md). Each P-384 worker verifies the
frozen signatures before timing. The supporting OpenSSL code and Cargo
dependencies sit outside the SDK dependency graph.

The checked-in [Apple M4 Max baseline](results/apple-m4-max-macos-arm64.json)
compares the existing implementations. The eight-input Poseidon call led
its Rust reference. The other three Starknet hash scenarios showed a
smaller gap to Rust in the opposite direction. P-384 checked signing had
the largest gap. Its workload includes two fixed candidate computations,
a secure entropy acquisition and a post-sign check on Jezero, and the
provider's own nonce generation plus a separate EVP verification on
OpenSSL. The measurements cover these complete call paths and do not
attribute their gaps to individual kernels.

For repeated runs on the same host, `--baseline FILE` validates the machine,
toolchain and workload metadata. Within each paired round it divides the
Jezero median by the reference median. It fails if the median of those
ratios increases by more than 3% over the previous receipt. This adjusts
for shared drift while preserving all absolute timings in the receipt.
In the [repeat run](results/apple-m4-max-macos-arm64-repeat.json), absolute
Poseidon medians increased 3.50% and 4.00% without a crypto code change.
The paired ratios changed by −4.83% and −0.24%, respectively.

## Hash suite

Run the separate hash suite with libb2 and OpenSSL available through
`pkg-config`. The installed OpenSSL provider must expose `KECCAK-256`.

```sh
bench/run --suite hash --output bench/results/$(uname -m)-hash-local.json
```

Run each implementation on identical 128-message public corpora at 64 B
and 4 KiB per call. Each measured short-message sample makes 32,768 calls,
and each 4 KiB sample makes 2,048 calls. The workers verify a frozen known
answer before timing and compare a checksum of every measured output across
implementations. The known answers come from the project's
[RFC, BLAKE3 and NIST vectors](../vectors/hashes/SOURCE.md) and the
[empty-input Keccak-256 value in EIP-1052](https://eips.ethereum.org/EIPS/eip-1052).

| Algorithm | References |
| --- | --- |
| BLAKE2s-256 | Installed libb2 and pinned RustCrypto BLAKE2 0.10.6 |
| BLAKE3 | Official Rust and C 1.8.7 from the lockfile-pinned crate |
| SHA-384 | OpenSSL digest API |
| SHA3-384 and Keccak-256 | OpenSSL digest API and the pinned XKCP compact C implementation |

The suite fetches the [CC0 XKCP compact source](https://github.com/XKCP/XKCP/blob/79847d2922fff4470ca640dfa9de4fd9ea8be43a/Standalone/CompactFIPS202/C/Keccak-readable-and-compact.c)
into scratch and verifies its SHA-256. To use a local copy of that exact
source, set `JEZERO_XKCP_SOURCE=/path/to/Keccak-readable-and-compact.c`.
Cargo fetches lockfile-pinned source as needed. The XKCP rows measure its
compact reference, and the OpenSSL rows provide an optimized comparison
on this host.

The [Apple M4 Max hash receipt](results/apple-m4-max-macos-arm64-hash.json)
contains 18 paired comparisons and the raw samples. Use that separate
receipt for `bench/run --suite hash --baseline FILE`. The default
`--suite crypto` retains the six Starknet and P-384 scenarios.

The [same-code repeat](results/apple-m4-max-macos-arm64-hash-repeat.json)
flagged the 4 KiB SHA-384 case at +5.96% on the paired median ratio. The
Jezero median moved from 5.67 µs to 5.96 µs and the OpenSSL median moved from
2.17 µs to 2.19 µs. This host showed enough run-to-run variation to cross
the 3% threshold in one hash scenario without an implementation change.

`scripts/check --bench` runs the repository gate, then compares against the
checked-in Apple M4 Max baseline. Set `JEZERO_BENCH_BASELINE` to a matching
receipt to run the same gate against another baseline. The new receipt is
written to `.zig-cache/bench-latest.json`.
