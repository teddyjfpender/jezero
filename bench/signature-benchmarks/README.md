# Cairo signature benchmarks

This adapter invokes Mohiiit's Cairo signature benchmarks as an external tool.
The pinned checkout contains experimental ArgentAccount 0.5.0 configurations
and retains three signed one-FRI STRK transfers per configuration. The December
8 campaign contains 32 configurations and the December 9 campaign contains
five, for 111 signed inputs. Mohiiit's benchmark code and documentation carry
GPL-3.0, and included third-party components retain their individual terms.
[Pinned upstream source and licensing](https://github.com/Mohiiit/cairo-signature-benchmarks/tree/c543485c7e306f4b9b253996bd6c210a546e25c9)

## Select an archived input

```sh
git clone https://github.com/Mohiiit/cairo-signature-benchmarks.git /path/to/signature-benchmarks
git -C /path/to/signature-benchmarks checkout --detach c543485c7e306f4b9b253996bd6c210a546e25c9
export SIGNATURE_BENCHMARKS=/path/to/signature-benchmarks

python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" list
python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" list dec09
python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" recorded dec09 slhb --sample 1
```

The adapter checks the checkout revision and tracked working tree. `list` reads
the campaign IDs, scheme IDs and account configuration names from the upstream
measurement registry. `recorded` emits archived data and the Sierra account and
verifier class IDs from `offline/fixtures/<campaign>/<scheme>/<sample>.json`.
The upstream source map identifies the corresponding Cairo implementations.
[Upstream account and scheme registry](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/source-map.md)

## Replay validation

Use Python 3.10 or later, Scarb 2.18.0, Starknet Foundry 0.59.0, and Universal
Sierra Compiler 2.9.0. Put those versions on `PATH` or point `--tools-bin` at
their `bin` directory. Scarb may populate its test dependency cache on first
use. The replay uses the archived class artifacts and signed context in a
temporary directory and checks the measured Sierra gas and Cairo steps against
the retained counters.

```sh
python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" \
  --tools-bin /path/to/pinned/bin run dec09 slhb --sample 1
```

`--mode sierra-gas` and `--mode cairo-steps` select individual counters.
Omitting `--sample` replays all three samples for the scheme. Use `argent` for
the Stark ECDSA baseline or `slhb` for the documented BLAKE2s sample. The
`dec08 caps` fixture is substantially larger.
[Upstream offline replay and tool requirements](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/offline/README.md)

Sample 1 from `dec09` matched the archived account validation counters on an
Apple M4 Max running arm64 macOS 15.3.1.

| Scheme | Sierra gas | Raw Cairo steps |
| --- | ---: | ---: |
| `argent` | 255,085 | 1,114 |
| `falcon-stored` | 25,938,005 | 150,406 |
| `sp` | 5,567,286 | 42,574 |
| `slhb` | 60,315,409 | 456,187 |
| `slh128` | 395,008,203 | 102,047 |

The upstream `slh128` control replays a transaction rejected by the live
validation cap with a higher allowance. Its counters describe that replay.

## Verify archive metadata and identities

```sh
python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" check

npm ci --ignore-scripts --prefix "$SIGNATURE_BENCHMARKS/offline/verify-identities"
python3 bench/signature-benchmarks/run.py --upstream "$SIGNATURE_BENCHMARKS" identities
```

`check` verifies archive digests, the PIE container, public output, parameters
and old/new block-header bindings. `identities` uses the upstream checker with
Node.js 22 or later to recompute the class and 111 transaction hashes. The
archived SNOS and STWO timings retain their original measurement context. These
adapter commands cover retained artifacts and account validation. The upstream
proving guide describes full-block proving and cryptographic proof verification.
[Upstream proving guide](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/reproduction/README.md)
