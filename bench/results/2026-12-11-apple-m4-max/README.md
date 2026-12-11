# December 11 native benchmark receipts

These runs used an Apple M4 Max on macOS 15.3.1 with Zig 0.17.1 and OpenSSL
4.0.3. Each receipt contains six alternating rounds with five samples per
worker. The suites ran sequentially without CPU pinning. An unrelated
single-core process was active during portions of the existing suite runs.

```sh
for suite in crypto hash xmss falcon p256 falcon-native; do
    bench/run --suite "$suite" --output "/path/to/results/$suite.json"
done
```

| Suite | Scenarios | Receipt |
| --- | ---: | --- |
| Starknet hash and P-384 | 6 | [crypto.json](crypto.json) |
| BLAKE2s, BLAKE3, SHA-384, SHA3-384 and Keccak-256 | 18 | [hash.json](hash.json) |
| XMSS-SHA2_10_256 | 2 | [xmss.json](xmss.json) |
| Falcon-512 SHAKE verification | 1 | [falcon.json](falcon.json) |
| P-256 signing and verification | 2 | [p256.json](p256.json) |
| Falcon-512 native BLAKE2s before and after | 1 | [falcon-native.json](falcon-native.json) |

Comparing the first three receipts with their matching historical Apple M4 Max
receipts crossed the 3% paired-median gate in four scenarios. P-384 checked
signing was 3.50% slower relative to OpenSSL. The 64-byte BLAKE2s case was
3.03% slower relative to libb2. XMSS key generation and verification were
4.44% and 5.99% slower relative to the RFC reference. The crypto package
implementations were unchanged across these comparisons. The recorded host
conditions and unchanged source leave timing variability as a possible cause.
The earlier [Falcon optimization receipt](../apple-m4-max-macos-arm64-falcon-radix2.json)
contains eight rounds and a second scenario for its direct before-and-after
comparison.

The P-256 receipt measures the same crypto library revision as the other
reruns with three benchmark files added or changed in the worktree. Their
SHA-256 digests at measurement are recorded here.

```text
39c6bd81d8746d486f29ef26b65821dfe188764800f6885890d384993fb7eddc  bench/run
0d6fdfe3f0bf59cd7fc182db0f00e6bd00ad0e19262bc068a134ad65cc93cb93  bench/openssl.c
6e1522eb15990f92be03759f6f134af546d701f73a8bbe655bd2072836489c7b  bench/p256.zig
```
