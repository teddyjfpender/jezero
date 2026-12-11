//! SHA-256 of each full frame, with standard SHA-256 padding.

use core::integer::u128_byte_reverse;
use core::num::traits::DivRem;
use core::sha256::compute_sha256_u32_array;
use super::{WORD_BASE, chain_node, circuit, step1_node};

fn to_sha_words(word: u64) -> (u32, u32) {
    let reversed = u128_byte_reverse(word.into()) / WORD_BASE;
    let (high, low) = DivRem::div_rem(reversed, 0x100000000);
    (high.try_into().unwrap(), low.try_into().unwrap())
}

fn from_sha_words(a: u32, b: u32, c: u32, d: u32) -> u128 {
    let a: u128 = a.into();
    let b: u128 = b.into();
    let c: u128 = c.into();
    u128_byte_reverse(a * 0x1000000000000000000000000 + b * WORD_BASE + c * 0x100000000 + d.into())
}

/// Words in a frame and limbs of the digest represent byte strings in little-endian order.
pub(crate) fn digest_frame(words: [u64; 8]) -> u256 {
    let [a, b, c, d, e, f, g, h] = words;
    let (a0, a1) = to_sha_words(a);
    let (b0, b1) = to_sha_words(b);
    let (c0, c1) = to_sha_words(c);
    let (d0, d1) = to_sha_words(d);
    let (e0, e1) = to_sha_words(e);
    let (f0, f1) = to_sha_words(f);
    let (g0, g1) = to_sha_words(g);
    let (h0, h1) = to_sha_words(h);
    let [a, b, c, d, e, f, g, h] = compute_sha256_u32_array(
        array![a0, a1, b0, b1, c0, c1, d0, d1, e0, e1, f0, f1, g0, g1, h0, h1], 0, 0,
    );
    u256 { low: from_sha_words(a, b, c, d), high: from_sha_words(e, f, g, h) }
}

pub(crate) type ChainState = u256;

#[derive(Copy, Drop)]
pub(crate) struct ChainFrame {
    kind: u8,
    layer: u32,
    address: u64,
    index: u32,
    depth: u32,
}

pub(crate) fn chain_frame(
    kind: u32, layer: u32, address: u64, index: u32, depth: u32,
) -> ChainFrame {
    ChainFrame { kind: kind.try_into().unwrap(), layer, address, index, depth }
}

pub(crate) fn chain_state(node: u256) -> ChainState {
    node
}

pub(crate) fn chain_value(node: ChainState) -> u256 {
    node
}

pub(crate) fn extend_one(
    frame: ChainFrame, step: u32, node: ChainState, special: bool,
) -> ChainState {
    let nodes = [node];
    let answer = circuit(
        frame.kind, frame.layer, frame.address, frame.index, frame.depth, step, nodes.span(),
    );
    if special {
        step1_node(answer)
    } else {
        chain_node(answer)
    }
}

pub(crate) fn extend_three(
    frame: ChainFrame, step: u32, node: ChainState, left: ChainState, right: ChainState,
) -> ChainState {
    let nodes = [node, left, right];
    let answer = circuit(
        frame.kind, frame.layer, frame.address, frame.index, frame.depth, step, nodes.span(),
    );
    chain_node(answer)
}

#[cfg(test)]
mod tests {
    use super::digest_frame;

    #[test]
    fn sha256_zero_frame() {
        assert_eq!(
            digest_frame([0, 0, 0, 0, 0, 0, 0, 0]),
            0x4bfb5927a93198eae8f0d920233d00439b9709d36eef982730206ad142fda5f5,
        );
    }
}
