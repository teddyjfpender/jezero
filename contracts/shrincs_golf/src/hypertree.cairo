//! Exact WOTS rank decoding, folded leaves and authentication paths from SkelScheme.lean.

use core::num::traits::DivRem;
use crate::codec::{ParsedSig, Position, auth0, layer_slot, leaf_idx, path_len, shallow, sibling};
use crate::hash::{chain_node, circuit, merkle_node, wots};

mod wots_table;
use wots_table::{
    PACKED_CDF_43, PACKED_CDF_54, ROW_OFFSETS_43, ROW_OFFSETS_54, TOTAL_COUNTS_43, TOTAL_COUNTS_54,
};

const WORD_RADIX_0: u128 = 3932138059078085353945536883126920;
const WORD_RADIX_1: u128 = 3375594372784055822939621682083396;
const WORD_RADIX_3: u128 = 3314937321959258818499682779276580;
const HIT_COUNT: u128 = 124275;
const TOP_MATCH_MASK: u128 = 0x7ffff;

#[derive(Copy, Drop)]
struct Counts {
    width: u32,
    offsets: Span<u32>,
    totals: Span<u64>,
    packed: Span<u128>,
}

fn cdf(table: Counts, size: u32, sum: u32) -> u64 {
    let maximum = size * (table.width - 1);
    let total = *table.totals.at(size);
    if sum >= maximum {
        return total;
    }
    let reflected = sum > maximum / 2;
    let column = if reflected {
        maximum - 1 - sum
    } else {
        sum
    };
    let index = *table.offsets.at(size) + column;
    let (word, limb) = DivRem::div_rem(index, 2);
    let (high, low) = DivRem::div_rem(*table.packed.at(word), 0x10000000000000000);
    let prefix: u64 = if limb == 0 {
        low.try_into().unwrap()
    } else {
        high.try_into().unwrap()
    };
    if reflected {
        total - prefix
    } else {
        prefix
    }
}

fn count(table: Counts, size: u32, sum: u32) -> u64 {
    let prefix = cdf(table, size, sum);
    if sum == 0 {
        prefix
    } else {
        prefix - cdf(table, size, sum - 1)
    }
}

fn unrank_half(table: Counts, mut size: u32, mut sum: u32, mut rank: u64, ref digits: Array<u32>) {
    while size != 0 {
        size -= 1;
        let prefix = cdf(table, size, sum);
        let mut low = 0;
        let mut high = core::cmp::min(sum, table.width - 1);
        // Digits are ordered numerically. The number of words through digit d
        // is the prefix difference of the counts from sum - d through sum.
        while low != high {
            let mid = (low + high) / 2;
            let tail = cdf(table, size, sum - mid - 1);
            if rank < prefix - tail {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        rank -= prefix - cdf(table, size, sum - low);
        sum -= low;
        digits.append(low);
    };
}

fn unrank(table: Counts, left: u32, right: u32, sum: u32, mut rank: u128) -> Option<Array<u32>> {
    let mut left_sum = 0;
    while left_sum != sum + 1 {
        let left_count: u128 = count(table, left, left_sum).into();
        let right_count: u128 = count(table, right, sum - left_sum).into();
        let size = left_count * right_count;
        if rank < size {
            let (left_rank, right_rank) = DivRem::div_rem(rank, right_count.try_into().unwrap());
            let mut digits = array![];
            unrank_half(table, left, left_sum, left_rank.try_into().unwrap(), ref digits);
            unrank_half(table, right, sum - left_sum, right_rank.try_into().unwrap(), ref digits);
            return Some(digits);
        }
        rank -= size;
        left_sum += 1;
    }
    None
}

fn wots_digits(layer: u32, rank: u128) -> Option<Array<u32>> {
    if layer == 0 || layer == 2 {
        let offsets = ROW_OFFSETS_54;
        let totals = TOTAL_COUNTS_54;
        let packed = PACKED_CDF_54;
        unrank(
            Counts {
                width: 54, offsets: offsets.span(), totals: totals.span(), packed: packed.span(),
            },
            11,
            10,
            444,
            rank,
        )
    } else {
        let offsets = ROW_OFFSETS_43;
        let totals = TOTAL_COUNTS_43;
        let packed = PACKED_CDF_43;
        let sum = if layer == 1 {
            400
        } else {
            399
        };
        unrank(
            Counts {
                width: 43, offsets: offsets.span(), totals: totals.span(), packed: packed.span(),
            },
            11,
            11,
            sum,
            rank,
        )
    }
}

fn decode_wots(layer: u32, digest: u256) -> Option<(Array<u32>, u128)> {
    let (radix, carry_radix) = match layer {
        0 | 2 => (WORD_RADIX_0, 45635_u128),
        1 => (WORD_RADIX_1, 53159_u128),
        _ => (WORD_RADIX_3, 54132_u128),
    };
    let word = u256 { low: digest.low, high: digest.high & 0xffff };
    let width: u256 = radix.into();
    let limit = width * (HIT_COUNT * carry_radix).into();
    if word >= limit {
        return None;
    }
    let (quotient, rank) = DivRem::div_rem(word, width.try_into().unwrap());
    let carry: u128 = quotient.try_into().unwrap();
    let digits = wots_digits(layer, rank.try_into().unwrap())?;
    Some((digits, carry % carry_radix))
}

fn fold_ok(digits: Span<u32>, ordinary: u32, pairs: u32) -> bool {
    let d0 = *digits.at(ordinary);
    let d1 = *digits.at(ordinary + 1);
    let d2 = *digits.at(ordinary + 2);
    (3 <= d0 || pairs - 3 <= d2 || pairs <= d1)
        && (3 <= d1 || 6 <= d0 || pairs <= d2)
        && (pairs - 6 <= d2 || pairs - 3 <= d1 || pairs <= d0)
}

#[derive(Copy, Drop)]
struct Layer {
    number: u32,
    tree: u64,
    leaf: u32,
    max_step: u32,
    chain_offset: u32,
    ordinary: u32,
    pairs: u32,
}

fn ordinary_chain(layer: Layer, chain: u32, digit: u32, mut node: u256) -> u256 {
    let mut step = layer.max_step - digit;
    while step != layer.max_step {
        let digest = circuit(
            0, layer.number, layer.tree, layer.leaf, chain, step, array![node].span(),
        );
        node = chain_node(digest);
        step += 1;
    }
    node
}

fn absorbing_chain(layer: Layer, chain: u32, digit: u32, ends: Span<u256>, mut node: u256) -> u256 {
    let mut step = layer.max_step - digit;
    while step != layer.max_step {
        let pair = (3 * (chain - layer.ordinary) + layer.max_step - 1 - step) % layer.pairs;
        let index = 2 * pair;
        let left = *ends.at(index);
        let right = if index + 1 < layer.ordinary {
            *ends.at(index + 1)
        } else {
            0
        };
        let digest = circuit(
            0, layer.number, layer.tree, layer.leaf, chain, step, array![node, left, right].span(),
        );
        node = chain_node(digest);
        step += 1;
    }
    node
}

fn folded_leaf(layer: Layer, columns: Span<u32>, sig: @ParsedSig) -> u256 {
    let mut ends = array![];
    let mut chain = 0;
    while chain != layer.ordinary {
        let node = *sig.chains.at(layer.chain_offset + chain);
        ends.append(ordinary_chain(layer, chain, *columns.at(chain), node));
        chain += 1;
    }
    let mut absorbing = array![];
    while chain != layer.ordinary + 3 {
        let node = *sig.chains.at(layer.chain_offset + chain);
        absorbing.append(absorbing_chain(layer, chain, *columns.at(chain), ends.span(), node));
        chain += 1;
    }
    merkle_node(circuit(1, layer.number, layer.tree, layer.leaf, 0, 0, absorbing.span()))
}

fn ordered(index: u32, node: u256, sibling: u256) -> (u256, u256) {
    if (index & 1) == 0 {
        (node, sibling)
    } else {
        (sibling, node)
    }
}

fn tree_hash(layer: Layer, index: u32, height: u32, nonce: u32, pair: (u256, u256)) -> u256 {
    let (left, right) = pair;
    circuit(2, layer.number, layer.tree, index, height, nonce, array![left, right].span())
}

/// Verifies one exact hypertree layer. Returns the pair signed above it, or the final
/// 128-bit public key on layer 3. All loops are bounded by the pinned WOTS dimensions.
pub fn verify_layer(
    position: Position, sig: @ParsedSig, auth_top: u256, layer: u32, message: (u256, u256),
) -> Option<((u256, u256), u128)> {
    if layer >= 4 {
        return None;
    }
    let (divisor, max_step, chain_offset, ordinary): (u64, u32, u32, u32) = match layer {
        0 => (0x200, 53, 47, 18),
        1 => (0x80000, 42, 68, 19),
        2 => (0x10000000, 53, 90, 18),
        _ => (0x2000000000, 42, 111, 19),
    };
    let leaves = position.leaves;
    let leaf = *leaves.span().at(layer);
    let tree = position.packed / divisor;
    let pairs = (ordinary + 1) / 2;
    let shape = Layer { number: layer, tree, leaf, max_step, chain_offset, ordinary, pairs };
    let (left, right) = message;
    let digest = wots(layer, tree, leaf, *sig.ctr.at(layer), left, right);
    let (columns, carry) = decode_wots(layer, digest)?;
    if !fold_ok(columns.span(), ordinary, pairs) {
        return None;
    }
    let first_sibling = auth0(layer, sig, carry)?;
    let computed_leaf = folded_leaf(shape, columns.span(), sig);
    let height = shallow(layer, leaf);
    let index = leaf_idx(layer, leaf);
    let first = tree_hash(
        shape,
        index / 2,
        height,
        *sig.nonce.at(layer),
        ordered(index, computed_leaf, first_sibling),
    );
    let mut node = merkle_node(first);
    let climb = path_len(layer, leaf) - 2;
    let base = layer_slot(position, layer);
    let mut index = index / 2;
    let mut n = 0;
    while n != climb {
        let sibling_node = sibling(position, sig, base + n, node);
        let answer = tree_hash(
            shape, index / 2, height + 1 + n, 0, ordered(index, node, sibling_node),
        );
        node = merkle_node(answer);
        index /= 2;
        n += 1;
    }
    if layer == 3 {
        let top_sibling = auth_top + (node.low & TOP_MATCH_MASK).into();
        let answer = tree_hash(shape, 0, 8, 0, ordered(index, node, top_sibling));
        Some(((0, 0), answer.low))
    } else {
        Some((ordered(index, node, sibling(position, sig, base + climb, node)), 0))
    }
}

#[cfg(test)]
mod tests {
    use super::{WORD_RADIX_0, WORD_RADIX_1, WORD_RADIX_3, wots_digits};

    #[test]
    #[available_gas(200000000)]
    fn matches_split_and_lexicographic_rank_vectors() {
        // Independent enumerator follows cntW, splitFind and digFind from S2795/Wots.lean.
        let width54 = array![
            4, 13, 26, 38, 1, 41, 25, 11, 48, 9, 17, 22, 43, 2, 1, 1, 26, 18, 4, 52, 42,
        ];
        let layer1 = array![
            17, 16, 9, 29, 17, 32, 8, 22, 11, 11, 28, 0, 0, 0, 0, 0, 0, 32, 42, 42, 42, 42,
        ];
        let layer3 = array![
            0, 0, 0, 0, 0, 0, 32, 42, 42, 42, 42, 0, 0, 0, 0, 0, 0, 31, 42, 42, 42, 42,
        ];
        assert_eq!(wots_digits(0, WORD_RADIX_0 / 2).unwrap().span(), width54.span());
        assert_eq!(wots_digits(2, WORD_RADIX_0 / 2).unwrap().span(), width54.span());
        assert_eq!(wots_digits(1, WORD_RADIX_1 / 2).unwrap().span(), layer1.span());
        assert_eq!(wots_digits(3, WORD_RADIX_3 / 2).unwrap().span(), layer3.span());
        let last = array![
            42, 42, 42, 42, 42, 42, 42, 42, 42, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(wots_digits(3, WORD_RADIX_3 - 1).unwrap().span(), last.span());
        assert!(wots_digits(3, WORD_RADIX_3).is_none());
    }
}
