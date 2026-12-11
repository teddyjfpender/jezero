//! Shared S2795 wire frames and promoted candidate node reductions.

use core::integer::u128_byte_reverse;
use core::num::traits::DivRem;

#[cfg(feature: "blake2s")]
mod blake2s;
#[cfg(not(feature: "blake2s"))]
mod sha256;
#[cfg(feature: "blake2s")]
use blake2s as oracle;
use oracle::digest_frame;

pub use oracle::{ChainState, chain_frame, chain_state, chain_value, extend_one, extend_three};
#[cfg(not(feature: "blake2s"))]
use sha256 as oracle;

// Chain bounds are checked by the decoder. FTS and WOTS use counters bounded
// by their public chain lengths, so the BLAKE2s counter fits in the field.
#[cfg(feature: "blake2s")]
pub(crate) type ChainStep = felt252;
#[cfg(not(feature: "blake2s"))]
pub(crate) type ChainStep = u32;

pub const WORD_BASE: u128 = 0x10000000000000000;

const CHAIN_LOW: u128 = 0x2000000000000000000000000000000;
const MERKLE_LOW: u128 = 0x1000000000000000000000000000000;

pub(crate) fn words(value: u128) -> (u64, u64) {
    let (high, low) = DivRem::div_rem(value, 0x10000000000000000);
    (low.try_into().unwrap(), high.try_into().unwrap())
}

fn node_frame(header: u64, address: u64, a: u256, b: u256, c: u256) -> u256 {
    let (a0, a1) = words(a.low);
    let (b0, b1) = words(b.low);
    let (c0, c1) = words(c.low);
    digest_frame([header, address, a0, a1, b0, b1, c0, c1])
}

fn hi_bit(node: u256) -> u64 {
    (node.high & 1).try_into().unwrap()
}

pub fn circuit(
    kind: u8, layer: u32, word1: u64, index: u32, depth: u32, step: u32, mut nodes: Span<u256>,
) -> u256 {
    let a = nodes.pop_front().map(|node| *node).unwrap_or(0);
    let b = nodes.pop_front().map(|node| *node).unwrap_or(0);
    let c = nodes.pop_front().map(|node| *node).unwrap_or(0);
    let kind: u64 = (kind & 15).into();
    let layer: u64 = (layer & 15).into();
    let index: u64 = (index & 4095).into();
    let depth: u64 = (depth & 31).into();
    let step: u64 = (step & 127).into();
    let mask = hi_bit(a) + 2 * hi_bit(b) + 4 * hi_bit(c);
    let header = kind * 0x100
        + layer * 0x1000
        + index * 0x10000
        + depth * 0x10000000
        + step * 0x200000000
        + mask * 0x10000000000;
    node_frame(header, word1, a, b, c)
}

pub fn wots(layer: u32, tree: u64, leaf: u32, counter: u32, left: u256, right: u256) -> u256 {
    let layer: u64 = (layer & 15).into();
    let leaf: u64 = (leaf & 4095).into();
    let counter: u64 = (counter & 0xffffff).into();
    let header = 4
        + layer * 0x100
        + leaf * 0x1000
        + counter * 0x1000000
        + (hi_bit(left) + 2 * hi_bit(right)) * 0x1000000000000;
    node_frame(header, tree, left, right, 0)
}

/// The account API passes the external message bytes as a big-endian integer.
pub fn message(salt: u128, message: u256) -> u256 {
    let (r0, r1) = words(salt);
    let (m0, m1) = words(u128_byte_reverse(message.high));
    let (m2, m3) = words(u128_byte_reverse(message.low));
    digest_frame([3, r0, r1, m0, m1, m2, m3, 0])
}

fn reduce_node(answer: u256, low_radix: u128, high_radix: u128) -> u256 {
    let low = answer.low % low_radix;
    let high = (answer.high % WORD_BASE) % high_radix;
    // The chain radix exceeds 128 bits. Split the high coefficient before shifting.
    let (carry, high) = DivRem::div_rem(high, if low_radix == CHAIN_LOW {
        128
    } else {
        256
    });
    u256 { low: low + high * low_radix, high: carry }
}

pub fn chain_node(answer: u256) -> u256 {
    reduce_node(answer, CHAIN_LOW, 135)
}

pub(crate) fn step1_node(answer: u256) -> u256 {
    reduce_node(answer, CHAIN_LOW, 143)
}

pub fn merkle_node(answer: u256) -> u256 {
    reduce_node(answer, MERKLE_LOW, 135)
}
