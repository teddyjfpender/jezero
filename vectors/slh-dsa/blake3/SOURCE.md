# PQC Suite B SLH-DSA-BLAKE3 vectors

The source is the [PQC Suite B RustCrypto fork](https://github.com/PQC-Suite-B/signatures/tree/b392fe82d2d9770142477a576a758a233888bc0a/slh-dsa)
at `b392fe82d2d9770142477a576a758a233888bc0a`, dual-licensed
Apache-2.0 OR MIT. The upstream `slh-dsa/tests/blake3_keygen.json` and
`slh-dsa/tests/blake3_sig.json` provide the original raw cases, distinct
from NIST ACVP. Each parameter set uses the first key case and a
published deterministic and hedged raw signing case.
The 128f hedged record is upstream case 4 and uses an 8,192-byte message to exercise BLAKE3 across multiple 1,024-byte chunks.

For each set, `oracle.rs` also calls the pinned Rust implementation's
`try_sign_with_context` using the first published secret key, the fixed
context and 311-byte message encoded in the generator. The `f` sets use
hedged randomness and the `s` sets use deterministic signing. All keys
and randomness in these fixtures are public test data.

Each binary fixture starts with a two-byte key case number, a one-byte
signature case count, and the expected secret and public keys. Each case
then stores a flag byte (bit 0 hedged, bit 1 pure), one-byte context
length, two-byte signing case number (zero for generated pure), two-byte
message length, the secret key, optional randomness, signature, context
and message. Integer fields are big-endian.

The Rust reference uses BLAKE3 XOF in its ordinary mode. It uses the
following transcripts for an `n`-byte secret value and an `m`-byte digest.

| Function | BLAKE3 XOF input | Output bytes |
| --- | --- | ---: |
| `F`, `H`, `T_l` | `PK.seed || ADRS || node values` | n |
| `PRF` | `PK.seed || ADRS || SK.seed` | n |
| `PRF_msg` | `SK.prf || opt_rand || M′` | n |
| `H_msg` | `R || PK.seed || PK.root || M′` | m |

`ADRS` is the full 32-byte address. Pure cases use
`M′ = 0x00 || context_len:u8 || context || message`. Raw published cases
pass their bytes directly as `M′`. Each scheme uses the SHAKE set's tree
parameters and wire sizes.

To regenerate from the repository root, pass a checkout that contains
the pinned reference commit. The generator extracts only that commit to
scratch and builds the helper with the upstream Cargo lock.

```sh
python3 vectors/slh-dsa/blake3/generate.py /path/to/PQC-Suite-B-signatures
```

Workspace tests read these frozen fixtures from disk through Zig's
`@embedFile`.
