# Local SLH-DSA benchmark

Measure checked pure-mode signing and verification for the twelve FIPS 205
SHA2 and SHAKE parameter sets and the six experimental internal BLAKE3
parameter sets.

```sh
python3 -B bench/slh-dsa/run.py --zig /path/to/zig \
    --output /tmp/slh-dsa-resources.json
```

The runner builds the installed adapter and its pinned fastslhdsa dependency
with Zig 0.17.1, ReleaseFast and native CPU features. It uses the first
pure-mode case for each parameter set from the checked-in NIST ACVP fixtures
and the independent PQC Suite B oracle fixtures. The worker imports the keys,
checks the signing output against the full frozen signature and warms both
operations before timing. It checks the produced bytes after each signing
sample and requires every timed verification to succeed.
[ACVP sources](../../vectors/slh-dsa/SOURCE.md)
· [PQC Suite B sources](../../vectors/slh-dsa/blake3/SOURCE.md).

Each sample measures one checked signing call and a separate batch of 16
successful verification calls. Key import, entropy acquisition and exact
signature comparison run outside the timing interval. The transcript retains
all raw samples, medians, fixture and program hashes, machine details, build
configuration, and the message and context sizes. The timed workloads use
the signature mode from each fixture. The experimental BLAKE3 fast parameter
sets use frozen hedge bytes, and the other measured cases use deterministic
signing. The samples characterize the installed implementation on their
respective fixture inputs.

The retained run covers all 18 parameter sets on an Apple M4 Max with arm64
macOS 15.3.1. Sample medians for the 128s variants are below.

| Variant | Checked signing | Verification |
| --- | ---: | ---: |
| SHA2-128s | 58.377 ms | 35.836 µs |
| SHAKE-128s | 251.601 ms | 150.156 µs |
| Experimental BLAKE3-128s | 367.443 ms | 201.695 µs |

[All parameter sets and raw samples](results/apple-m4-max-macos-arm64.json).


## BLAKE3 fixed-input optimization

The retained path packs the public seed, address and one or two node inputs
for F, H and PRF into a fixed-size stack buffer. It hashes those bytes with
the standard BLAKE3 implementation and clears the temporary node inputs.
The reference test compares the packed path against separate streaming
updates, including in-place F. The signing test injects faults and checks
that the signer clears rejected output.

For a paired comparison, create a clean worktree at `569102a` and run the
command above with `--samples 2` from baseline, candidate, candidate, then
baseline. Use separate output files for the four runs. The retained run used
Zig 0.17.1 with ReleaseFast and native CPU features on an Apple M4 Max. All
18 parameter sets matched the frozen signature bytes. The table gives pooled
medians for the six BLAKE3 sets.

| Variant | Checked signing before → after | Verification before → after |
| --- | ---: | ---: |
| 128s | 372.513 → 342.416 ms | 201.435 → 189.201 µs |
| 128f | 19.870 → 18.207 ms | 580.964 → 536.272 µs |
| 192s | 1,015.094 → 965.314 ms | 446.185 → 419.255 µs |
| 192f | 50.010 → 47.248 ms | 1,278.569 → 1,226.193 µs |
| 256s | 896.069 → 871.162 ms | 648.448 → 633.547 µs |
| 256f | 98.885 → 95.828 ms | 1,278.409 → 1,252.335 µs |

The BLAKE3 results improved in both paired rounds. The 256-set gains were
small. A custom vector-compression trial regressed on the same fixtures.
[Retained before/after samples](results/apple-m4-max-macos-arm64-blake3-optimized.json)
and [trial samples](results/apple-m4-max-macos-arm64-blake3-trials.json).
