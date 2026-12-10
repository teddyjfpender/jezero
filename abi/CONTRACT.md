# C ABI contract

ABI version 1 exports deterministic PVID derivation, strict transaction
preparation and record inspection, hedged local P-256 signing, and storage
witness verification for both registered suites. The caller assigns the
profile to serialized identifier bytes and provides the exact 48-byte replay
domain for transaction and witness operations. The caller supplies trusted
checkpoint metadata for proofs and fresh CSPRNG entropy for every signature.

`sz_verify_checkpoint` authenticates a decided native block against the
independently pinned native and consensus genesis IDs. It takes both genesis
frames, the candidate package and the Ed25519 certificate. Success writes the
big-endian height, full decision ID and state root. Verification failure
returns `SZ_INVALID_WITNESS` without modifying the output.

`sz_check_executable` checks exact CASM bytes and an external selector
against the pinned strict declared-call image rules. `SZ_OK` reports a
completed check with either the selected offset, bytecode size and syscall
hint flag or a reason from the `SZ_EXECUTABLE_*` constants. This check covers
the executable image. Transaction admission and proof checks still run on the node.

Callers own all external buffers. Fixed parameters must point to valid
storage for their complete type. Pass an original pointer and size returned
by `sz_alloc` to `sz_free` exactly once. Reuse `SZ_BUFFER_TOO_SMALL` to size
variable replies. The Zig library copies output into the caller's storage
before returning. API version 1 is pre-release.
