# Starknet JSON-RPC contract

A client has an explicit compile-time Starknet profile. Profile identity is part of addresses, class hashes, nonces, storage keys, block hashes and transaction hashes. Starknet and strict Blakenet values use distinct types.

The profile limits the acknowledged RPC versions. The live handshake reads `starknet_chainId` and `starknet_specVersion`. The provider translates the portable pending reference to `pending` through 0.8.x and `pre_confirmed` starting in 0.9.0. L1-accepted block references require 0.9.0 or later. Each write rechecks the chain ID and RPC version before sending the transaction. The provider sends each write once and reports a failure without automatic resubmission.

Methods that return `Owned(T)` hold response data and borrowed slices until deinitialization. Scalar results and branded hashes are returned by value. A `RemoteRpcError` retains the server code, message and optional data through `lastRpcError()` until the next RPC request or deinitialization. A client is used by one call at a time.

Write methods accept a profile-branded V3 broadcast envelope, including an optional expected transaction hash. A simulation-only version is refused by submission. The caller supplies a validly signed envelope of the matching kind with the named wire fields appropriate for the negotiated release. An empty signature may be supplied to simulation or fee estimation with `SKIP_VALIDATE`. Receipt polling returns the typed receipt on the selected L2 or L1 finality, including reverted execution and its receipt details.

The method names, parameter shapes and version-specific block tags follow the versioned Starknet OpenRPC definitions. [RPC 0.10.2 read methods](https://github.com/starkware-libs/starknet-specs/blob/v0.10.2/api/starknet_api_openrpc.json) · [RPC 0.10.2 writes](https://github.com/starkware-libs/starknet-specs/blob/v0.10.2/api/starknet_write_api.json)
