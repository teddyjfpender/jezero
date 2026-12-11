# Crypto baselines

Choose a suite by workload. Native suites report elapsed time per operation.
The Cairo suites report compiler resource counts or node validation gas.

| Workload | Command from the repository root | Evidence |
| --- | --- | --- |
| Starknet hashes and P-384 | `bench/run` | Paired Rust and OpenSSL comparisons |
| BLAKE2s, BLAKE3, SHA-384, SHA3-384, Keccak-256 | `bench/run --suite hash` | Paired native references at 64 B and 4 KiB |
| P-256 | `bench/run --suite p256` | Paired OpenSSL checked signing and verification |
| Stark ECDSA | `python3 -B bench/stark-ecdsa/run.py` | Paired Rust checked signing and compressed-x verification |
| Falcon-512 SHAKE | `bench/run --suite falcon` | Paired PQClean verification |
| XMSS | `bench/run --suite xmss` | Paired RFC 8391 key generation and verification |
| SLH-DSA | `python3 -B bench/slh-dsa/run.py` | Local checked signing and verification for SHA-2, SHAKE, and experimental BLAKE3 |
| SHRINCS Golf | `python3 -B bench/shrincs-golf/measure.py` | Paired Cairo resource counts for the two bundled oracles |

See the [December 11 Apple M4 Max receipts](results/2026-12-11-apple-m4-max/README.md)
for the native reruns. The [SHRINCS Golf guide](shrincs-golf/README.md) separates
the Cairo resource measurements from [stock Devnet](shrincs-golf/README.md#stock-starknet-devnet-smoke)
validation gas. The [external Cairo adapter](signature-benchmarks/README.md)
replays pinned account benchmarks from its own source archive.


The next optimization pass compared the same frozen inputs on the Apple M4
Max. The [Falcon package receipt](../packages/crypto/falcon/bench/README.md#grouped-packed-coefficient-decoding)
covers grouped coefficient decoding. The [XMSS receipt](../packages/crypto/xmss/bench/README.md)
covers public-seed prefix reuse. The [SLH-DSA receipt](slh-dsa/README.md#blake3-fixed-input-optimization)
covers fixed BLAKE3 inputs and the [SHRINCS receipt](shrincs-golf/README.md#before-and-after-chain-traversal)
covers paired Cairo resource measurements.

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

## P-256 suite

```sh
bench/run --suite p256 --output bench/results/$(uname -m)-p256-local.json
```

The workers reuse the [Perseverance signed Invoke fixture](../vectors/perseverance/SOURCE.md).
Before timing, each verifies its low-S signature over the BLAKE2s-256
transaction digest and rejects the same one-bit digest change. Signing times the
default hedged Jezero API with its post-sign check, and OpenSSL EVP with its
own nonce generation and a separate verification call. Verification uses raw
scalars in Jezero and DER in OpenSSL. The workers import their test key and
encode the frozen signature before timing.

The [P-256 receipt](results/2026-12-11-apple-m4-max/p256.json) recorded these
times in microseconds per call on Apple M4 Max.

| Operation | Jezero median / minimum | OpenSSL median / minimum |
| --- | ---: | ---: |
| Checked signing | 159.50 / 157.86 | 43.98 / 42.76 |
| Verification | 83.15 / 82.39 | 32.47 / 31.93 |

## XMSS suite

```sh
bench/run --suite xmss --output bench/results/$(uname -m)-xmss-local.json
```

Both workers reconstruct the XMSS-SHA2_10_256 public key from the exact
[frozen seeds](../vectors/xmss/SOURCE.md). Before timing, each checks the
encoded public key, accepts all four detached signatures at indices 0, 1, 511
and 1022, and rejects a bit flipped in the first signature. Timed samples
measure a fresh seeded key generation or 512 stateless verifications of the
four transcripts.

The C worker uses the [pinned RFC 8391 C reference](https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6)
basic core with OpenSSL SHA-256. Jezero key generation builds a reusable
64 KiB public tree. The C algorithm constructs the same public root and
discards its traversal workspace. The verifier comparison uses the
implementations' normal interfaces. Jezero takes the detached signature and
message, and the RFC verifier takes their concatenation and recovers the
message. Signing, persistence and the optimized BDS reference are outside
this benchmark.

Use `JEZERO_XMSS_REFERENCE=/path/to/xmss-reference` to supply a local
checkout at the pin. Otherwise the harness fetches the CC0 source into
scratch. The [M4 Max receipt](results/apple-m4-max-macos-arm64-xmss.json)
stores the raw times and median/minimum per operation.

## Falcon SHAKE suite

```sh
bench/run --suite falcon --output bench/results/$(uname -m)-falcon-local.json
```

The Jezero worker verifies the [OpenZeppelin Falcon-512 SHAKE fixture](../vectors/falcon/SOURCE.md)
in its packed account representation. The reference worker verifies the same
Falcon public key, signed polynomial, 40-byte salt and 32-byte SHAKE message
using the [pinned PQClean clean verifier](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/crypto_sign/falcon-512/clean).

The SHAKE fixture has its own public key. Setup inverts that key's evaluation
form to recover coefficients for the standard compressed verifier and checks
the inverse against the separate demo key with published coefficients.
PQClean gives its public key and signature standard Falcon encodings before
timing. Each worker accepts the valid transcript and rejects the same
one-bit message change. Timing covers native hint-based verification in
Jezero and compressed verification in PQClean. The two formats verify the
same cryptographic transcript. This row excludes native BLAKE2s Falcon and
signing.

Use `JEZERO_PQCLEAN_REFERENCE=/path/to/PQClean` to supply a local checkout
at the pin. Otherwise the harness fetches the source into scratch. The
[M4 Max receipt](results/apple-m4-max-macos-arm64-falcon.json) records all
times for the initial direct root evaluation. To compare an earlier Jezero
revision with the current radix-2 transform in the same run, use
`bench/run --suite falcon --falcon-before a00c5b5 --rounds 8`.

In the interleaved M4 Max before and after pairs, median verification fell
from 1,399.08 µs (1,397.24 µs minimum) to 36.63 µs (35.78 µs minimum).
The paired speedup was 38.2×. The second comparison in the same run measured
37.06 µs (35.83 µs minimum) for Jezero and 18.20 µs (17.16 µs minimum)
for PQClean. [Raw pairs](results/apple-m4-max-macos-arm64-falcon-radix2.json)

## Native Falcon BLAKE2s suite

```sh
bench/run --suite falcon-native --output bench/results/$(uname -m)-falcon-native-local.json
```

Both workers verify the same packed public key, 60-word signature and
full-width BLAKE2s transaction digest from the frozen Perseverance Invoke
fixture. Both check acceptance and reject a one-bit digest change before
timing. The benchmark compares the current Zig verifier with Jezero commit
`a00c5b5`, which evaluates the polynomials separately at each root.
The pinned upstream wallet provides the independent fixture check.
The timed comparison measures the change in Jezero's own verifier.
[Fixture provenance](../vectors/perseverance/SOURCE.md).

On Apple M4 Max, the current verifier took 40.11 µs median and 38.46 µs
minimum. The earlier revision took 1,401.94 µs median and 1,397.63 µs
minimum. The median paired speedup was 34.97×.
[Raw native BLAKE2s pairs](results/2026-12-11-apple-m4-max/falcon-native.json).

`scripts/check --bench` runs the repository gate, then compares against the
checked-in Apple M4 Max baseline. Set `JEZERO_BENCH_BASELINE` to a matching
receipt to run the same gate against another baseline. The new receipt is
written to `.zig-cache/bench-latest.json`.

## December 11 native reruns

The native suites ran serially on Apple M4 Max using Zig 0.17.1.
See the [raw receipts and conditions](results/2026-12-11-apple-m4-max/README.md).
