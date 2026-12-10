# Starknet identifier contract

Identifiers carry the complete supplied profile at compile time. Address
and storage key constructors require a valid Patricia key below 2^251.
Native address and storage key derivation reduce modulo 2^251−256.

Sierra hash inputs include the exact ABI string that will be submitted to
the network. An already-stringified ABI is retained verbatim. Parsing a
Scarb ABI array produces the same flattened JSON field order and separator
spacing used by Starknet class tooling. The resulting string is submitted
unchanged when using the resulting class hash. Sierra class hashes reduce
modulo 2^251−256.

Compiled class hashing requires an explicit hash version and accepts a
nested segment layout, or a missing layout for a single bytecode segment.
The segment tree must consume the entire bytecode. Parser allocations belong
to the artifact until `deinit`. The supported artifact types cover Sierra and
CASM. Cairo 0 JSON export and class hashing remain separate work.
