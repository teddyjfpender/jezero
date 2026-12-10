# Perseverance wallet provider contract

The provider validates the profile before sending writes and checks the returned parent and full transaction ID. Witnesses require independent verification against a trusted checkpoint. The last RPC error remains available until the next request.

`getClassAt` binds the address, class ID and artifacts to a single checkpoint.
Both artifact reads use the named decision and a per-artifact byte bound.
Callers release the returned Sierra and CASM with `ClassArtifacts.deinit`.

The package has version 0.0.0 and its public API may change before the first release.
