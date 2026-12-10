# Starknet-family SDK contract

A connected account checks its endpoint profile before asking the signer to sign. Strict Blakenet account submissions bind their genesis and require explicit nonce, resource bounds and compiler-exact artifacts. Starknet account submissions bind the chain ID and use the indicated account calldata layout. Starknet connected accounts accept an explicit nonce or query the pending nonce and require the caller to select resource bounds. A caller preparing concurrent writes for one account manages its nonce sequence.

For a deployed Blakenet account, `optionsAt` provides the nonce from a proof
at a caller-authenticated checkpoint. The returned options pin the parent.
An observed change before signing or before transport submission returns
`error.SubmissionHeadChanged`. Deploying a counterfactual account uses an
explicit nonce.

Network selection takes an explicit Starknet or Blakenet profile. Identifiers, account signers and signed records stay associated with their selected profile. A caller can use a provider directly for read-only work and for submitting previously signed transactions.

Slot migration checks the selector names and the original slot for named `slot-map/v2` paths and ByteArray words. The caller supplies the target layout, translates typed keys and values, and verifies the row's membership in the upstream manifest. Unsupported derivations, mismatched source slots and invalid destination keys fail before returning a pair.

The package has version 0.0.0 and its public API may change before the first release.
