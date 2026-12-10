# Starknet-family SDK contract

A connected account checks its endpoint profile before asking the signer to sign. Strict Blakenet account submissions bind their genesis and require explicit nonce, resource bounds and compiler-exact artifacts. Starknet account submissions bind the chain ID and use the indicated account calldata layout. Starknet connected accounts accept an explicit nonce or query the pending nonce and require the caller to select resource bounds. A caller preparing concurrent writes for one account manages its nonce sequence.

For a deployed Blakenet account, `optionsAt` provides the nonce from a proof
at a caller-authenticated checkpoint. The returned options pin the parent.
An observed change before signing or before transport submission returns
`error.SubmissionHeadChanged`. Deploying a counterfactual account uses an
explicit nonce.

Network selection takes an explicit Starknet or Blakenet profile. Identifiers, account signers and signed records stay associated with their selected profile. A caller can use a provider directly for read-only work and for submitting previously signed transactions.

`Network(profiles.perseverance_devnet).SlhRelay` prepares the transaction and outside forms for the pinned SLH-DSA-SHA2-128s account class. Its witness signer receives a profile-branded approval digest and the account's public key. The signer is responsible for verifying the signature and computing its cut checkpoints and SHA-256 counts. The SDK checks the cut shape, builds and signs all transaction envelopes, then waits for each successful relayer receipt before submitting the next stage.

Keep the `SlhRelay.Progress` passed to `execute` if a call fails. It contains the expiry and the expected transaction hash of each attempted stage. A stage recorded as `attempted` can have reached the node if a transport failure hid the response. Resolve ambiguous hashes with the provider's transaction status and receipt methods before starting a new relay. A progress record with attempted stages cannot be reused to submit. Start with a fresh progress record only after reconciling those hashes and the account and relayer nonces. The transaction form reuses a still-valid approval and skips previously expired approval hashes by increasing the tip within the upstream retry range.

Slot migration checks the selector names and the original slot for named `slot-map/v2` paths and ByteArray words. The caller supplies the target layout, translates typed keys and values, and verifies the row's membership in the upstream manifest. Unsupported derivations, mismatched source slots and invalid destination keys fail before returning a pair.

`migrateErc20` consumes the exact `blake-migration/scan-input/v1` bytes and a decompressed selection of `slot-map/v2` JSONL rows. The caller authenticates the digests independently. The SDK requires a complete match to the scan's recorded cells at the pinned block and checks each source slot, every `u256` limb, named felt252 text, recorded nonzero balances, and total supply. The supported layout is an 18-decimal OZ ERC20 with felt252 name and symbol at source and native Cairo ByteArray fields at destination. Address translation is an explicit caller policy. The result is an off-chain batch of target cells for the supplied contract, with links to the source cells and provenance.

`checkExecutable` reports image eligibility and the selected offset of a
declared strict Blakenet call. `ExecutableError` identifies failed structural
checks, and `ExecutableImage` records the selected offset, word count and
presence of syscall hints. Declaration, transaction composition and
submission continue through their existing APIs. See the [admission contract](../core/admission/CONTRACT.md).

`Network(profile).Provider.getCertifiedHead` yields a checkpoint with a verified
decision ID for the static Ed25519 authority. `Account.optionsAt` binds nonce
verification and the submission parent to that decision when present.

The package has version 0.0.0 and its public API may change before the first release.
