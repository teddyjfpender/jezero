//! BLAKE2s-256 of the 64-byte frame, with the last-block flag set.

use core::blake::blake2s_finalize;
use core::num::traits::DivRem;
use super::{WORD_BASE, words};

fn to_blake_words(word: u64) -> (u32, u32) {
    let (high, low) = DivRem::div_rem(word, 0x100000000);
    (low.try_into().unwrap(), high.try_into().unwrap())
}

fn from_blake_words(a: u32, b: u32, c: u32, d: u32) -> u128 {
    let b: u128 = b.into();
    let c: u128 = c.into();
    let d: u128 = d.into();
    a.into() + b * 0x100000000 + c * WORD_BASE + d * 0x1000000000000000000000000
}

pub(crate) fn digest_frame(words: [u64; 8]) -> u256 {
    let [a, b, c, d, e, f, g, h] = words;
    let (a0, a1) = to_blake_words(a);
    let (b0, b1) = to_blake_words(b);
    let (c0, c1) = to_blake_words(c);
    let (d0, d1) = to_blake_words(d);
    let (e0, e1) = to_blake_words(e);
    let (f0, f1) = to_blake_words(f);
    let (g0, g1) = to_blake_words(g);
    let (h0, h1) = to_blake_words(h);
    let iv = initial_state();
    let frame = BoxTrait::new([a0, a1, b0, b1, c0, c1, d0, d1, e0, e1, f0, f1, g0, g1, h0, h1]);
    let [a, b, c, d, e, f, g, h] = blake2s_finalize(iv, 64, frame).unbox();
    u256 { low: from_blake_words(a, b, c, d), high: from_blake_words(e, f, g, h) }
}

#[derive(Copy, Drop)]
pub(crate) struct ChainFrame {
    header_low: u32,
    header_high: u32,
    address_low: u32,
    address_high: u32,
    iv: Box<[u32; 8]>,
}

pub(crate) fn chain_frame(kind: u32, layer: u32, word1: u64, index: u32, depth: u32) -> ChainFrame {
    let (address_low, address_high) = to_blake_words(word1);
    ChainFrame {
        header_low: kind * 0x100 + layer * 0x1000 + index * 0x10000 + depth % 16 * 0x10000000,
        header_high: depth / 16,
        address_low,
        address_high,
        iv: initial_state(),
    }
}

#[derive(Copy, Drop)]
pub(crate) struct ChainState {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    high: u32,
}

pub(crate) fn chain_state(node: u256) -> ChainState {
    let (first, second) = words(node.low);
    let (a, b) = to_blake_words(first);
    let (c, d) = to_blake_words(second);
    ChainState { a, b, c, d, high: node.high.try_into().unwrap() }
}

pub(crate) fn chain_value(state: ChainState) -> u256 {
    let ChainState { a, b, c, d, high } = state;
    let low: felt252 = Into::<u32, felt252>::into(a)
        + 0x100000000
            * (Into::<u32, felt252>::into(b)
                + 0x100000000
                    * (Into::<u32, felt252>::into(c)
                        + 0x100000000 * Into::<u32, felt252>::into(d)));
    u256 { low: low.try_into().unwrap(), high: high.into() }
}

#[inline(always)]
fn finish_chain(answer: [u32; 8], special: bool) -> ChainState {
    let [a, b, c, d, e, f, _, _] = answer;
    let w2: u64 = (Into::<u32, felt252>::into(e) + Into::<u32, felt252>::into(f) * 0x100000000)
        .try_into()
        .unwrap();
    let residue: u64 = if special {
        w2 % 143
    } else {
        w2 % 135
    };
    let (high, coefficient) = DivRem::div_rem(residue, 128);
    let d: felt252 = (d % 0x2000000).into();
    let d: u32 = (d + Into::<u64, felt252>::into(coefficient) * 0x2000000).try_into().unwrap();
    ChainState { a, b, c, d, high: high.try_into().unwrap() }
}

fn initial_state() -> Box<[u32; 8]> {
    // The unkeyed 32-byte BLAKE2s parameter block changes only IV word zero.
    BoxTrait::new(
        [
            0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ],
    )
}

#[inline(always)]
pub(crate) fn extend_one(
    frame: ChainFrame, step: u32, node: ChainState, special: bool,
) -> ChainState {
    let upper: u32 = (Into::<u32, felt252>::into(frame.header_high)
        + Into::<u32, felt252>::into(step) * 2
        + Into::<u32, felt252>::into(node.high) * 256)
        .try_into()
        .unwrap();
    let input = BoxTrait::new(
        [
            frame.header_low, upper, frame.address_low, frame.address_high, node.a, node.b, node.c,
            node.d, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    );
    finish_chain(blake2s_finalize(frame.iv, 64, input).unbox(), special)
}

#[inline(always)]
pub(crate) fn extend_three(
    frame: ChainFrame, step: u32, node: ChainState, left: ChainState, right: ChainState,
) -> ChainState {
    let upper: u32 = (Into::<u32, felt252>::into(frame.header_high)
        + Into::<u32, felt252>::into(step) * 2
        + Into::<u32, felt252>::into(node.high) * 256
        + Into::<u32, felt252>::into(left.high) * 512
        + Into::<u32, felt252>::into(right.high) * 1024)
        .try_into()
        .unwrap();
    let input = BoxTrait::new(
        [
            frame.header_low, upper, frame.address_low, frame.address_high, node.a, node.b, node.c,
            node.d, left.a, left.b, left.c, left.d, right.a, right.b, right.c, right.d,
        ],
    );
    finish_chain(blake2s_finalize(frame.iv, 64, input).unbox(), false)
}

#[cfg(test)]
mod tests {
    use super::super::{CHAIN_LOW, chain_node, circuit, reduce_node};
    use super::{chain_frame, chain_state, chain_value, digest_frame, extend_one, extend_three};

    #[test]
    fn packed_chain_matches_the_portable_frame() {
        let node = u256 { low: 0x0123456789abcdef00000123456789ab, high: 1 };
        let left = u256 { low: 0xfeedba9876000111223300, high: 0 };
        let right = u256 { low: 0xffffffff00000000ffff0000, high: 1 };
        let address = 0x1234567890abcdef;
        let single = chain_frame(3, 14, address, 9, 2);
        let triple = chain_frame(0, 1, address, 971, 21);
        let one = [node];
        let three = [node, left, right];
        assert_eq!(
            chain_value(extend_one(single, 11, chain_state(node), false)),
            chain_node(circuit(3, 14, address, 9, 2, 11, one.span())),
        );
        assert_eq!(
            chain_value(extend_one(single, 0, chain_state(node), true)),
            reduce_node(circuit(3, 14, address, 9, 2, 0, one.span()), CHAIN_LOW, 143),
        );
        assert_eq!(
            chain_value(
                extend_three(triple, 41, chain_state(node), chain_state(left), chain_state(right)),
            ),
            chain_node(circuit(0, 1, address, 971, 21, 41, three.span())),
        );
    }

    #[test]
    fn blake2s_zero_frame() {
        assert_eq!(
            digest_frame([0, 0, 0, 0, 0, 0, 0, 0]),
            0xa354b48ae3566f9a353fc5b89b95e488f61a54bcb609ef90b4424fd57cdb09ae,
        );
    }
}
