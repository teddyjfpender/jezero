# XMSS contract

This package implements XMSS-SHA2_10_256, OID 1. It owns RFC public-key
and detached signature encodings and a canonical 72-byte state encoding.
Its tree cache contains public hashes, occupies 64 KiB and belongs to the
caller. Signing and verification allocate no memory.

A signing operation requests the entire contiguous range in a single
compare-and-advance call before deriving any signature. A successful caller
callback must certify that its update is durable and protected from rollback.
All signing processes for a key must share that store. The package depends
on the caller's storage for persistence and synchronization, including
provisioning and recovery. Caller-owned output becomes available on success.
A release failure clears the batch and leaves its indices consumed.

`StaleState` reports a concurrent or obsolete checkpoint.
`PersistenceFailed` covers a durable write that failed or whose outcome is
uncertain. `Exhausted` indicates the requested indices exceed the fixed
limit. Malformed state, mismatched public keys or caches, invalid batch
buffers and failed signature release checks produce typed errors. Stateless
verification returns false for malformed or invalid signatures.

The version 0.0.0 API and checkpoint format may change before the first
release. RFC wire encodings are covered by frozen vectors. XMSS^MT, other
hash parameter sets, Cairo integration, and binary side-channel qualification
remain open.
