# Keccak benchmarks

The [workspace hash suite](../../../../bench/README.md#hash-suite) compares
Keccak-256 and SHA3-384 one-shot hashing with OpenSSL and the pinned XKCP
compact C source. The 64-byte and 4 KiB cases cover both Keccak and FIPS 202
padding domains. SHAKE and optimized XKCP backends remain outside this
receipt.
