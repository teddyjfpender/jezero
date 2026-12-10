# PSTC witness contract

A verifier authenticates storage membership or absence and the contract nonce
against a caller-supplied trusted root, height, suite, genesis and owner.
Nodes are strictly sorted, structurally canonical, hash-checked, bounded and
used by the requested paths. Output memory belongs to the caller.

Class witnesses check the queried key, class-trie root, and contracts sibling
against the same state checkpoint. Artifact verification checks the source and
executable commitments in their respective PSTC domains and re-derives the PVID
source ID before returning a compiled ID.

Certificate verification takes independently supplied native and consensus
genesis IDs and the corresponding binary frames. It checks their shared
network, initial height, manifest and initial state. Static Ed25519 precommits
must cover more than two thirds of voting power. The signed candidate binds
the normalized inputs, complete result, decision ID and state root. The
result uses the network profile and can serve as a storage or class checkpoint.
The caller still decides freshness. Use the upstream replay or proof verifier
to independently verify execution.
