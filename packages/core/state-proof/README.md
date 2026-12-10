# PSTC witness verifier

Use `Verifier(profile).storage` to recover proven slot values and account
metadata from a Perseverance wallet proof. Obtain the root from an
independently authenticated checkpoint.

Use `Verifier(profile).class` for a native class membership or absence proof.
Its `Class.verifyArtifacts` checks the exact Sierra and CASM bytes against the
authenticated class leaf and returns the PVID compiled ID.

Build with Zig 0.17.1. The workspace test and live gates exercise this package.
