# P-256 prehash signatures contract

Default signing uses host-provided randomness and verifies the normalized signature before returning it. `signDeterministicUnhardened` is an explicit RFC 6979 replay path. Signatures use big-endian scalar pairs and verification requires low S. Side-channel qualification is pending.

The package has version 0.0.0 and its public API may change before the first release.
