# Strict class preflight contract

The caller supplies the exact CASM serialization expected by the node. The node remains authoritative for compilation, full class validation, fee consumption and declaration budgets.

## Declared-call executable image

`checkExecutable` is opt-in for the strict BLAKE2s and BLAKE3 declared-call
paths at Perseverance revision `5343a76c2c725b664b13525823ddb5e19190141b`. It
accepts the canonical Cairo 2.19.5 CASM text with up to 65,536 bytes, 1,024
bytecode words, 64 segments, 128 hints, and 64 external entries. Segments are
flat and cover the bytecode. External selectors are strictly ordered, each
entry supplies `range_check`, and the selected offset is within the image.
The constructor and L1 handler tables must be empty.

The recognized hints are segment allocation, gas comparison against a
32-bit immediate, and a syscall pointer at `fp[-5]` with an optional positive
32-bit displacement. Each typed hint must match its Pythonic mirror. The
result reports the selected offset, bytecode word count, and whether the class
contains a syscall hint.

The declaration check has its own limits. An executable image result covers
the artifact and selector only. Call execution, state access, gas, and proof
acceptance still depend on the validator.

The package has version 0.0.0 and its public API may change before the first release.
