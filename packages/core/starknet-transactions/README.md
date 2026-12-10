# Starknet V3 transactions

`Wire(profile)` provides `Invoke`, `Declare`, and `DeployAccount`.
Construct a transaction, call `digest` to obtain its profile-branded digest,
and pass a wallet signature to `signed` to produce an owned JSON-RPC value.
Declaration takes the flattened Sierra class and verifies that its identifier
matches the signed class hash.

Choose all three fee resources for current endpoints. The legacy two-resource
layout is available for historical SNIP-8 V3 records. Set the version to
`.query` when requesting a query-only digest. The default transaction version
is broadcast V3.
