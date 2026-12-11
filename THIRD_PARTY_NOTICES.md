# Third-party notices

## Starknet.js

The TypeScript compatibility entry point delegates ordinary Starknet operations
to the pinned npm package `starknet@10.8.0`.
[MIT License](https://github.com/starknet-io/starknet.js/blob/v10.8.0/LICENSE)

## fastslhdsa

The SLH-DSA adapter uses `gakonst/fastslhdsa` at commit
`d0f1c3846f02935dab4540b4b61a2571e7b649de`. The upstream project is available
under your choice of [Apache License 2.0](https://github.com/gakonst/fastslhdsa/blob/d0f1c3846f02935dab4540b4b61a2571e7b649de/LICENSE-APACHE)
or [MIT License](https://github.com/gakonst/fastslhdsa/blob/d0f1c3846f02935dab4540b4b61a2571e7b649de/LICENSE-MIT).

The opt-in SLH-DSA-BLAKE3 implementation follows the PQC Suite B construction at
commit `b392fe82d2d9770142477a576a758a233888bc0a`. The independent fixtures and
the reference implementation's MIT or Apache-2.0 licensing are recorded in the
[vector source record](vectors/slh-dsa/blake3/SOURCE.md).
