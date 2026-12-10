# PSTC witness contract

A verifier authenticates storage membership or absence and the contract nonce
against a caller-supplied trusted root, height, suite, genesis and owner.
Nodes are strictly sorted, structurally canonical, hash-checked, bounded and
used by the requested paths. Output memory belongs to the caller.

Class witnesses check the queried key, class-trie root, and contracts sibling
against the same state checkpoint. Artifact verification checks the source and
executable commitments in their respective PSTC domains and re-derives the PVID
source ID before returning a compiled ID.
