//! Exact WOTS rank decoding, folded leaves and authentication paths from SkelScheme.lean.

use crate::codec::{ParsedSig, Position, auth0, layer_slot, leaf_idx, path_len, shallow, sibling};
use crate::hash::{
    ChainState, chain_frame, chain_state, chain_value, circuit, extend_one, extend_three,
    merkle_node, wots,
};
use crate::wots::decode_wots;

const TOP_MATCH_MASK: u128 = 0x7ffff;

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

fn ordinary_chain(layer: Layer, chain: u32, digit: u32, node: u256) -> u256 {
    let mut step = layer.max_step - digit;
    let frame = chain_frame(0, layer.number, layer.tree, layer.leaf, chain);
    let mut state = chain_state(node);
    while step != layer.max_step {
        state = extend_one(frame, step, state, false);
        step += 1;
    }
    chain_value(state)
}

fn absorbing_chain(
    layer: Layer, chain: u32, digit: u32, ends: Span<ChainState>, node: u256,
) -> u256 {
    if digit == 0 {
        return node;
    }
    let mut step = layer.max_step - digit;
    let mut pair = (3 * (chain - layer.ordinary) + layer.max_step - 1 - step) % layer.pairs;
    let mut state = chain_state(node);
    let frame = chain_frame(0, layer.number, layer.tree, layer.leaf, chain);
    while step != layer.max_step {
        let index = 2 * pair;
        let left = *ends.at(index);
        let right = *ends.at(index + 1);
        state = extend_three(frame, step, state, left, right);
        pair = if pair == 0 {
            layer.pairs - 1
        } else {
            pair - 1
        };
        step += 1;
    }
    chain_value(state)
}

fn folded_leaf(layer: Layer, columns: Span<u32>, sig: @ParsedSig) -> u256 {
    let mut ends = array![];
    let mut chain = 0;
    while chain != layer.ordinary {
        let node = *sig.chains.at(layer.chain_offset + chain);
        ends.append(chain_state(ordinary_chain(layer, chain, *columns.at(chain), node)));
        chain += 1;
    }
    if layer.ordinary % 2 != 0 {
        ends.append(chain_state(0));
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
