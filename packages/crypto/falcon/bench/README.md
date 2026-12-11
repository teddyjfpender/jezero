# Falcon benchmarks

The [workspace Falcon SHAKE suite](../../../../bench/README.md#falcon-shake-suite)
compares verification of the same Falcon-512 SHAKE signature with PQClean.
Jezero consumes the packed account hint and PQClean consumes a standard
compressed Falcon signature. The benchmark covers the SHAKE transcript
and each implementation's own verifier.

Run `bench/run --suite falcon --falcon-before a00c5b5 --rounds 8` to include
the previous Jezero verifier as a paired comparison. Its root evaluation
used Horner's method. The current root transform preserves the wire ordering.
Both comparisons and the complete timing samples are in the
[M4 Max receipt](../../../../bench/results/apple-m4-max-macos-arm64-falcon-radix2.json).

## Grouped packed-coefficient decoding

Split each packed base-12,289 word into three-coefficient groups. This
reduces the wide divisions from eight or nine per limb to two, with 64-bit
arithmetic for the remaining digits. The Falcon key format, signatures
and both hash-to-point paths use their existing encodings.

On an Apple M4 Max with Zig 0.17.1 ReleaseFast, the three builds ran
in twelve counterbalanced rounds over the same frozen inputs. Each
sample timed 256 verifications after a 128-call worker warmup. The
table reports the median of round medians and the minimum in µs.

| Verifier | SHAKE median / minimum | BLAKE2s median / minimum |
| --- | ---: | ---: |
| Jezero `569102a` | 37.400 / 36.116 | 38.581 / 37.378 |
| Grouped radix decoding | 16.105 / 15.402 | 17.068 / 16.453 |
| Grouped decoding with fixed transform stages | 16.112 / 15.401 | 17.087 / 16.472 |

Grouped decoding sped up the paired median by 2.326× on SHAKE and
2.257× on native BLAKE2s. Specializing the transform stages gave a
0.98% paired gain on SHAKE and a 0.23% loss on BLAKE2s, so the retained
implementation uses grouped decoding alone. [Raw paired samples and
source, worker, and workload hashes](apple-m4-max-grouped-radix.json).

Repeat the retained comparison with the matching workspace suites and
their standard 128-call timing batches.

```sh
bench/run --suite falcon --falcon-before 569102a --rounds 12
bench/run --suite falcon-native --falcon-before 569102a --rounds 12
```
