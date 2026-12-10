# C ABI contract

ABI version 1 exports deterministic PVID derivation, strict transaction
preparation and record inspection, hedged local P-256 signing, and storage
witness verification for both registered suites. The caller assigns the
profile to serialized identifier bytes and provides the exact 48-byte replay
domain for transaction and witness operations. The caller supplies trusted
checkpoint metadata for proofs and fresh CSPRNG entropy for every signature.

Callers own all external buffers. Fixed parameters must point to valid
storage for their complete type. Pass an original pointer and size returned
by `sz_alloc` to `sz_free` exactly once. Reuse `SZ_BUFFER_TOO_SMALL` to size
variable replies. The Zig library copies output into the caller's storage
before returning. API version 1 is pre-release.
