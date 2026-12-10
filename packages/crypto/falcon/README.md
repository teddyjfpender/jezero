# Falcon-512 verification and account encodings

Import the `falcon` module to convert a standard 897-byte Falcon-512 public
key into the account's packed constructor, parse a Falcon hint signature, or
verify it against a full 32-byte digest. The account selects BLAKE2s or SHAKE256
hash-to-point explicitly.

For strict Blakenet signing, the Zig SDK's `Net.Account.ExternalFalcon` asks
your signer for the signature and checks it before submission. Key generation
and signing run in the signer. The package takes only public data and uses
Zig's standard library.

Run the known-answer tests through `scripts/check` from the repository root.
The independent vector sources are recorded under
[vectors/falcon](../../../vectors/falcon/SOURCE.md) and
[vectors/perseverance](../../../vectors/perseverance/SOURCE.md). See
[CONTRACT.md](CONTRACT.md) for the encodings and verification rules.
