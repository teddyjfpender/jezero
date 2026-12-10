# SHA-2 benchmarks

The [workspace hash suite](../../../../bench/README.md#hash-suite) compares
SHA-384 one-shot hashing against OpenSSL with 64-byte and 4 KiB messages.
The workers check the frozen NIST known answer before timing. Other SHA-2
variants and multi-message APIs remain outside this receipt.
