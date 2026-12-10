# Perseverance wallet provider contract

The provider validates the profile before sending writes and checks the returned parent and full transaction ID. Witnesses require independent verification against a trusted checkpoint. The last RPC error remains available until the next request.

`submitAt` requires the current head to match the caller's expected head and
uses its decision as the submission parent. A changed head causes
`error.SubmissionHeadChanged` before transaction submission.

`getClassAt` binds the address, class ID and artifacts to a single checkpoint.
Both artifact reads use the named decision and a per-artifact byte bound.
Callers release the returned Sierra and CASM with `ClassArtifacts.deinit`.

`getCertifiedHead` requires a pinned consensus authority, both genesis frames,
and a decided block above height zero. It requests the package and certificate
at the named decision and returns a checkpoint only when the quorum signature,
decision ID, height and state root agree. Callers may also pass a separately
trusted checkpoint to the proof methods. A checkpoint with a decision ID
requires an exact decision match.

The package has version 0.0.0 and its public API may change before the first release.
