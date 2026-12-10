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
