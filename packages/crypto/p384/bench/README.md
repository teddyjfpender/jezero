# P-384 benchmarks

Use the [workspace benchmark harness](../../../../bench/README.md) to compare
the checked SHA-384 signer and verifier with OpenSSL EVP. Checked signing
includes secure entropy acquisition and verification before returning from
the Jezero signer. The reference runs one EVP signing call and one EVP
verification call with initialized contexts. Verification uses two frozen
RFC 6979 cases. Key import and fixture parsing happen before timing.
