# XMSS benchmarks

The [workspace XMSS suite](../../../../bench/README.md#xmss-suite) compares
XMSS-SHA2_10_256 seeded key generation and verification with the basic RFC
8391 C reference. It covers four frozen transcripts and verifies a tampered
signature is rejected before timing. The Jezero key-generation operation
retains a public tree. Persistence and signing remain separate workloads.

Run a same-workload comparison from the repository root. The runner builds
the baseline from the specified commit and uses a local reference checkout
when `JEZERO_XMSS_REFERENCE` points to the exact RFC reference pin.

```sh
ZIG=/path/to/zig python3 -B bench/xmss-compare.py --before 569102a \
    --output /tmp/xmss-comparison.json
```

The address PRF reuses the complete SHA-256 block formed by its domain prefix
and public seed. Each mask and key still incorporates the full XMSS address.
The cached state derives from public input, and signing still evaluates each
fixed-length WOTS chain and applies the masked selection.

The Apple M4 Max macOS arm64 run used Zig 0.17.1 ReleaseFast and the
RFC 8391 C reference with OpenSSL 4.0.3. It alternated the worker order
in six rounds, each with three samples per worker and scenario. The
retained public-prefix implementation is recorded as `intermediate`.

| Workload | Baseline median (min) | Retained median (min) | RFC C median (min) | Retained/baseline paired ratio |
| --- | ---: | ---: | ---: | ---: |
| Seeded keygen | 132.73 ms (130.58 ms) | 100.26 ms (99.26 ms) | 542.03 ms (519.27 ms) | 0.754× |
| Detached verify | 72.80 µs (70.95 µs) | 52.67 µs (50.39 µs) | 294.36 µs (288.34 µs) | 0.720× |

A second trial reused the serialized address across mask derivations and used
a dedicated step-15 endpoint loop for key generation. Its paired changes vs.
the retained implementation were 0.65% for keygen and 1.24% for verify,
both below the workspace's 3% benchmark tolerance. The implementation
retains the simpler first round.
[Raw receipt](../../../../bench/results/apple-m4-max-macos-arm64-xmss-optimized.json)
