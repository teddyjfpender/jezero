# Cairo calldata contract

Functions and their named arguments are indexed from Sierra ABI entries.
Lists and spans have a felt length prefix. Structs and tuples follow
declaration order. Enums accept one named variant and serialize its
zero-based index then payload. Use an object such as `{"Some": 7}` or
`{"None": null}` for options. The encoder handles Uint256 as low then
high limbs, and emits ByteArray full UTF-8 chunks then the pending word
and byte count. Invalid ranges, unknown types and ambiguous names fail
with typed errors. The caller owns the encoded word slice.
