# BLAKE benchmarks

The [workspace hash suite](../../../../bench/README.md#hash-suite) compares
BLAKE2s-256 against libb2 and RustCrypto, and BLAKE3 against both official
implementations. Cases hash 64-byte and 4 KiB public messages one call at a
time. BLAKE2b, keyed hashing, XOF and batch APIs remain outside this receipt.
