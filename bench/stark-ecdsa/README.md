# Stark ECDSA benchmarks

From the repository root, use the workspace's pinned Zig 0.17.1, Rust and
Python 3.10 or newer. Cache the pinned Cargo dependencies once before running
the offline measurement.

```sh
cargo fetch --locked --manifest-path bench/stark-ecdsa/Cargo.toml
python3 -B bench/stark-ecdsa/run.py --zig /path/to/zig --output /tmp/stark-ecdsa.json
```

The Zig and Rust workers cycle through the same six frozen Starknet public
test transcripts. Before timing, each derives the expected public x-coordinate,
reproduces both deterministic signature scalars and the recovery parity,
accepts the frozen signatures and rejects a changed message. Every timed batch
must also match a checksum derived independently from the fixture.
[Fixture provenance and regeneration](../../vectors/starknet/SOURCE.md).

| Scenario | Timed calls |
| --- | --- |
| `sign_checked` | Jezero `Key.signDeterministic` versus `starknet-crypto` 0.8.1 RFC 6979 nonce generation and signing with an explicit post-sign verification. Jezero computes two fixed-work signing candidates. The Rust worker uses the first RFC 6979 nonce, which produces the expected signature on every fixture. |
| `verify_compressed_x` | Each implementation's verifier receives the raw public x-coordinate, digest, and signature scalars. This includes lifting x to a curve point. |

The runner builds before measurement and alternates the implementation order in
each pair. It rotates the scenario order between rounds. Each worker parses and
checks its inputs, then warms up with 24 calls before recording samples. The
default is six paired rounds with five 96-call samples per worker in each round.
The receipt includes raw elapsed nanoseconds, median and minimum per call, and
the median of the per-round Jezero-to-reference median ratios. Signing excludes
fresh entropy, key import, and network work. These timings measure complete call
paths for the stated inputs. Use the package's side-channel probe for a separate
timing diagnostic. [Side-channel probe](../../packages/crypto/stark-ecdsa/bench/README.md)

The Apple M4 Max macOS arm64 run used Zig 0.17.1 ReleaseFast and Rust 1.97.1
with native CPU flags. Lower times and ratios mean less time per call.

| Scenario | Jezero median (min), µs | Rust median (min), µs | Paired Jezero/Rust |
| --- | ---: | ---: | ---: |
| Checked deterministic sign | 375.56 (367.68) | 304.88 (298.74) | 1.232× |
| Compressed-x verify | 152.33 (149.28) | 211.91 (208.78) | 0.719× |

[Raw timing receipt](apple-m4-max-macos-arm64.json)
