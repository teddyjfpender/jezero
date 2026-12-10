# JSON-RPC transport contract

Replies preserve the RPC error code, message and optional data. The transport requires an exact request ID, RPC version and one result or error. HTTP uses bounded responses and leaves write retry policy to the caller.

The package has version 0.0.0 and its public API may change before the first release.
