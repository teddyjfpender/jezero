//! Direct verifier for Match/Machine/Defs.lean with the selected experimental hash oracle.

use core::integer::u128_byte_reverse;
use crate::codec::{decode, path_is_canonical, top_auth};
use crate::digest::{Digest, decode_digest};
use crate::fts::verify_fts;
use crate::hash;
use crate::hypertree::verify_layer;

fn recover_key(message: u256, signature: Span<felt252>) -> Option<u128> {
    let sig = decode(signature)?;
    let Digest {
        position, leaves, owners, ranks, carry,
    } = decode_digest(hash::message(sig.r, message))?;
    let auth_top = top_auth(@sig, carry)?;
    if !path_is_canonical(position) {
        return None;
    }
    let pair = verify_fts(position, leaves.span(), owners.span(), ranks.span(), @sig);
    let (pair, _) = verify_layer(position, @sig, auth_top, 0, pair)?;
    let (pair, _) = verify_layer(position, @sig, auth_top, 1, pair)?;
    let (pair, _) = verify_layer(position, @sig, auth_top, 2, pair)?;
    let (_, key) = verify_layer(position, @sig, auth_top, 3, pair)?;
    Some(key)
}

/// Signature felts hold successive big-endian groups of 31 bytes, with 30 bytes in the final group.
pub fn verify(message: u256, public_key: u128, signature: Span<felt252>) -> bool {
    recover_key(message, signature) == Some(u128_byte_reverse(public_key))
}
