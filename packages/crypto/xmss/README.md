# XMSS-SHA2_10_256

The package provides RFC 8391 XMSS-SHA2_10_256 (OID 1). Public keys are
68 bytes and detached signatures are 2,500 bytes. Key generation uses the
SP 800-208 seed expansion and a 64 KiB caller-owned cache of public Merkle
nodes. This is the algorithm implementation. Operational SP 800-208
requirements include a hardware cryptographic module.

Keep the secret key and the durable index in separate storage. Record
`key.initialState()` exactly once, when provisioning a fresh key. After a
restart or when rebuilding the tree, load the existing index. The canonical
72-byte state is the RFC public key followed by the big-endian next index.
One tree permits 1,024 signatures.

`sign` reserves one index and `signBatch` reserves a contiguous range.
Implement `Store.advanceFn` as one compare-and-advance operation in the
authoritative store for that public key. Verify the entire current record
equals `Reservation.before`, write `Reservation.after` durably, then return
success. Return `error.StaleState` if the comparison fails. All processes and
devices signing with this key must share that state. Storage must survive
power loss and prevent restorations from rolling the index back.

A process can crash immediately after the durable write. Recovery resumes
at the persisted next index and discards any unreturned signatures. On an
uncertain write return `error.PersistenceFailed`, then reload the state
before retrying. Signing verifies the completed transcript before returning.
If one signature in a batch fails this check, the output batch is cleared and
the reserved indices stay consumed.

Verification needs only the public key, message, and detached signature.
There is no built-in network profile for XMSS.
