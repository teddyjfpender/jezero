# Starknet V3 transaction contract

Invoke, Declare, and DeployAccount hash with Poseidon and bind the profile's
chain ID. The modern fee digest hashes tip, L1 gas, L2 gas and L1 data gas in
that order. The historical fee digest uses L1 and zero-valued L2 gas.
Invoke includes the array hash of proof facts only when they exist.

The declaration serializer rejects a mismatch between the computed Sierra
hash and the hash in the transaction. The caller supplies the compiled class
hash for the appropriate network hash version and is responsible for the
wallet signature. `Signed.deinit` releases all allocated JSON.
