# XMSS benchmarks

The [workspace XMSS suite](../../../../bench/README.md#xmss-suite) compares
XMSS-SHA2_10_256 seeded key generation and verification with the basic RFC
8391 C reference. It covers four frozen transcripts and verifies a tampered
signature is rejected before timing. The Jezero key-generation operation
retains a public tree. Persistence and signing remain separate workloads.
