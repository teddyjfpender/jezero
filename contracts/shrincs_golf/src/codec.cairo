//! Direct decoder for the 2,758-byte layout in the promoted SkelCodec.lean.

use core::integer::u128_byte_reverse;
use core::num::traits::{DivRem, WideMul};

const WIRE_FELTS: usize = 89;
const WIRE_BITS: u32 = 22064;
const OFF_STREAM: u32 = 15960;
const OFF_CARRY: u32 = 20080;
const OFF_TOP: u32 = 20496;
const OFF_SALT: u32 = 20576;
const OFF_MID: u32 = 20664;
const OFF_SMALL: u32 = 20792;
const STREAM_BITS: u32 = 4120;
const N_CHAIN_LIKE: u32 = 133;
const N_MERKLE: u32 = 36;
const SMALL_RADIX_COUNT: u32 = 185;
const WORD_RADIX: u128 = 0x10000000000000000;
const MERKLE_UNIT: u128 = 0x1000000000000000000000000000000;
const MERKLE_RADIX: u256 = 135 * 0x1000000000000000000000000000000;

const SMALL_RADICES: [u128; 17] = [
    1, 1, 1, 1, 11, 10, 10, 12, 114, 2624, 194, 167, 194, 164, 32, 512, 143,
];
const POWERS_OF_TWO: [u128; 128] = [
    0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000,
    0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000, 0x800000, 0x1000000,
    0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0x100000000,
    0x200000000, 0x400000000, 0x800000000, 0x1000000000, 0x2000000000, 0x4000000000, 0x8000000000,
    0x10000000000, 0x20000000000, 0x40000000000, 0x80000000000, 0x100000000000, 0x200000000000,
    0x400000000000, 0x800000000000, 0x1000000000000, 0x2000000000000, 0x4000000000000,
    0x8000000000000, 0x10000000000000, 0x20000000000000, 0x40000000000000, 0x80000000000000,
    0x100000000000000, 0x200000000000000, 0x400000000000000, 0x800000000000000, 0x1000000000000000,
    0x2000000000000000, 0x4000000000000000, 0x8000000000000000, 0x10000000000000000,
    0x20000000000000000, 0x40000000000000000, 0x80000000000000000, 0x100000000000000000,
    0x200000000000000000, 0x400000000000000000, 0x800000000000000000, 0x1000000000000000000,
    0x2000000000000000000, 0x4000000000000000000, 0x8000000000000000000, 0x10000000000000000000,
    0x20000000000000000000, 0x40000000000000000000, 0x80000000000000000000, 0x100000000000000000000,
    0x200000000000000000000, 0x400000000000000000000, 0x800000000000000000000,
    0x1000000000000000000000, 0x2000000000000000000000, 0x4000000000000000000000,
    0x8000000000000000000000, 0x10000000000000000000000, 0x20000000000000000000000,
    0x40000000000000000000000, 0x80000000000000000000000, 0x100000000000000000000000,
    0x200000000000000000000000, 0x400000000000000000000000, 0x800000000000000000000000,
    0x1000000000000000000000000, 0x2000000000000000000000000, 0x4000000000000000000000000,
    0x8000000000000000000000000, 0x10000000000000000000000000, 0x20000000000000000000000000,
    0x40000000000000000000000000, 0x80000000000000000000000000, 0x100000000000000000000000000,
    0x200000000000000000000000000, 0x400000000000000000000000000, 0x800000000000000000000000000,
    0x1000000000000000000000000000, 0x2000000000000000000000000000, 0x4000000000000000000000000000,
    0x8000000000000000000000000000, 0x10000000000000000000000000000,
    0x20000000000000000000000000000, 0x40000000000000000000000000000,
    0x80000000000000000000000000000, 0x100000000000000000000000000000,
    0x200000000000000000000000000000, 0x400000000000000000000000000000,
    0x800000000000000000000000000000, 0x1000000000000000000000000000000,
    0x2000000000000000000000000000000, 0x4000000000000000000000000000000,
    0x8000000000000000000000000000000, 0x10000000000000000000000000000000,
    0x20000000000000000000000000000000, 0x40000000000000000000000000000000,
    0x80000000000000000000000000000000,
];

// A chain's 120 low bits start at bit 120*i. Every 31 chains advance 15
// wire groups, or 30 lanes. Each row gives the starting lane, its shift
// divisor and mask, then the next lane's mask and multiplier. The masks
// retain exactly the portions of the 120-bit window in those two lanes.
const CHAIN_READ: [(u32, NonZero<u128>, u128, u128, u128); 31] = [
    (0, 0x1, 0xffffffffffffffffffffffffffffff, 0x0, 0x0),
    (1, 0x1, 0xffffffffffffffffffffffffffffff, 0x0, 0x0),
    (1, 0x1000000000000000000000000000000, 0xff, 0xffffffffffffffffffffffffffff, 0x100),
    (2, 0x10000000000000000000000000000, 0xff, 0xffffffffffffffffffffffffffff, 0x100),
    (3, 0x10000000000000000000000000000, 0xffff, 0xffffffffffffffffffffffffff, 0x10000),
    (4, 0x100000000000000000000000000, 0xffff, 0xffffffffffffffffffffffffff, 0x10000),
    (5, 0x100000000000000000000000000, 0xffffff, 0xffffffffffffffffffffffff, 0x1000000),
    (6, 0x1000000000000000000000000, 0xffffff, 0xffffffffffffffffffffffff, 0x1000000),
    (7, 0x1000000000000000000000000, 0xffffffff, 0xffffffffffffffffffffff, 0x100000000),
    (8, 0x10000000000000000000000, 0xffffffff, 0xffffffffffffffffffffff, 0x100000000),
    (9, 0x10000000000000000000000, 0xffffffffff, 0xffffffffffffffffffff, 0x10000000000),
    (10, 0x100000000000000000000, 0xffffffffff, 0xffffffffffffffffffff, 0x10000000000),
    (11, 0x100000000000000000000, 0xffffffffffff, 0xffffffffffffffffff, 0x1000000000000),
    (12, 0x1000000000000000000, 0xffffffffffff, 0xffffffffffffffffff, 0x1000000000000),
    (13, 0x1000000000000000000, 0xffffffffffffff, 0xffffffffffffffff, 0x100000000000000),
    (14, 0x10000000000000000, 0xffffffffffffff, 0xffffffffffffffff, 0x100000000000000),
    (15, 0x10000000000000000, 0xffffffffffffffff, 0xffffffffffffff, 0x10000000000000000),
    (16, 0x100000000000000, 0xffffffffffffffff, 0xffffffffffffff, 0x10000000000000000),
    (17, 0x100000000000000, 0xffffffffffffffffff, 0xffffffffffff, 0x1000000000000000000),
    (18, 0x1000000000000, 0xffffffffffffffffff, 0xffffffffffff, 0x1000000000000000000),
    (19, 0x1000000000000, 0xffffffffffffffffffff, 0xffffffffff, 0x100000000000000000000),
    (20, 0x10000000000, 0xffffffffffffffffffff, 0xffffffffff, 0x100000000000000000000),
    (21, 0x10000000000, 0xffffffffffffffffffffff, 0xffffffff, 0x10000000000000000000000),
    (22, 0x100000000, 0xffffffffffffffffffffff, 0xffffffff, 0x10000000000000000000000),
    (23, 0x100000000, 0xffffffffffffffffffffffff, 0xffffff, 0x1000000000000000000000000),
    (24, 0x1000000, 0xffffffffffffffffffffffff, 0xffffff, 0x1000000000000000000000000),
    (25, 0x1000000, 0xffffffffffffffffffffffffff, 0xffff, 0x100000000000000000000000000),
    (26, 0x10000, 0xffffffffffffffffffffffffff, 0xffff, 0x100000000000000000000000000),
    (27, 0x10000, 0xffffffffffffffffffffffffffff, 0xff, 0x10000000000000000000000000000),
    (28, 0x100, 0xffffffffffffffffffffffffffff, 0xff, 0x10000000000000000000000000000),
    (29, 0x100, 0xffffffffffffffffffffffffffffff, 0x0, 0x0),
];

// Rows are indexed by the shallow flags of layers 1 and 3. A slot stores
// its offset in the 4,120-bit stream followed by five bits for its match count.
// These are the prefix sums of (120 - matched_bits) in SkelCodec.slotBits.
const PATH_SLOTS: [u32; 144] = [
    3, 3753, 7305, 10854, 14496, 18341, 22021, 25702, 29351, 32969, 36520, 40102, 43744, 47588,
    51300, 55013, 58694, 62343, 65961, 69512, 73094, 76736, 80580, 84293, 87974, 91623, 95241,
    98793, 102341, 106016, 109860, 113572, 117284, 120998, 124647, 128264, 3, 3748, 7465, 11017,
    14566, 18208, 22053, 25733, 29414, 33063, 36681, 40232, 43814, 47456, 51300, 55012, 58725,
    62406, 66055, 69673, 73224, 76806, 80448, 84292, 88005, 91686, 95335, 98953, 102505, 106053,
    109728, 113572, 117284, 120998, 124647, 128264, 3, 3748, 7465, 11017, 14566, 18208, 22053,
    25733, 29414, 33063, 36681, 40232, 43814, 47456, 51300, 55013, 58694, 62343, 65961, 69512,
    73094, 76736, 80580, 84293, 87974, 91623, 95241, 98793, 102341, 106016, 109860, 113572, 117284,
    120998, 124647, 128264, 3, 3748, 7460, 11177, 14729, 18278, 21920, 25765, 29445, 33126, 36775,
    40393, 43944, 47526, 51168, 55012, 58725, 62406, 66055, 69673, 73224, 76806, 80448, 84292,
    88005, 91686, 95335, 98953, 102505, 106053, 109728, 113572, 117284, 120998, 124647, 128264,
];

#[derive(Drop)]
pub struct ParsedSig {
    pub r: u128,
    pub ctr: Array<u32>,
    pub nonce: Array<u32>,
    pub auth_top_rem: u128,
    pub auth0_rem: Array<u128>,
    pub chains: Array<u256>,
    hi: Array<u32>,
    words: Array<u128>,
}

#[derive(Copy, Drop)]
pub struct Position {
    pub leaves: [u32; 4],
    pub packed: u64,
    pub u_log: u32,
}

fn pow2(bits: u32) -> u128 {
    let powers = POWERS_OF_TWO;
    *powers.span().at(bits)
}

fn mask(bits: u32) -> u128 {
    if bits == 128 {
        0xffffffffffffffffffffffffffffffff
    } else {
        pow2(bits) - 1
    }
}

// Store the little-endian [15-byte, 16-byte] groups directly.
fn unpack_groups(mut signature: Span<felt252>) -> Option<Array<u128>> {
    if signature.len() != WIRE_FELTS {
        return None;
    }
    let mut words = array![];
    let tail: u256 = (*signature.pop_back().unwrap()).into();
    for group in signature {
        let group: u256 = (*group).into();
        if group.high >= MERKLE_UNIT {
            return None;
        }
        words.append(u128_byte_reverse(group.high) / 256);
        words.append(u128_byte_reverse(group.low));
    }
    if tail.high >= MERKLE_UNIT / 256 {
        return None;
    }
    words.append(u128_byte_reverse(tail.high) / 65536);
    words.append(u128_byte_reverse(tail.low));
    Some(words)
}

// Read at most 120 bits from the alternating 15- and 16-byte lanes.
fn read(words: Span<u128>, offset: u32, width: u32) -> u128 {
    let (group, in_group) = DivRem::div_rem(offset, 248);
    let (index, shift, available) = if group == 88 {
        if in_group < 112 {
            (176, in_group, 112 - in_group)
        } else {
            (177, in_group - 112, 240 - in_group)
        }
    } else if in_group < 120 {
        (2 * group, in_group, 120 - in_group)
    } else {
        (2 * group + 1, in_group - 120, 248 - in_group)
    };
    let first = *words.at(index) / pow2(shift);
    if width <= available {
        first & mask(width)
    } else {
        first | ((*words.at(index + 1) & mask(width - available)) * pow2(available))
    }
}

fn radix(index: u32) -> u128 {
    if index < 17 {
        let radices = SMALL_RADICES;
        *radices.span().at(index)
    } else {
        135
    }
}

fn decode_small(words: Span<u128>) -> Option<Array<u32>> {
    let mut limbs = array![];
    // Use a uniformly 64-bit limb radix with a shorter leading limb.
    let leading_width = (WIRE_BITS - OFF_SMALL) % 64;
    let mut offset = WIRE_BITS - leading_width;
    limbs.append(read(words, offset, leading_width));
    while offset > OFF_SMALL {
        offset -= 64;
        limbs.append(read(words, offset, 64));
    }

    let mut digits = array![];
    let mut index = 0;
    while index < SMALL_RADIX_COUNT {
        // Peel eight mixed-radix digits per division. Each divisor is the
        // product of the radices in its batch, including the shorter tail.
        let (divisor, end): (NonZero<u128>, u32) = match index {
            0 => (13200, 8),
            8 => (5051872722951340032, 16),
            16 => (116861758439765625, 24),
            184 => (135, 185),
            _ => (110324037687890625, index + 8),
        };
        let mut quotient = array![];
        let mut remainder: u128 = 0;
        for limb in limbs.span() {
            let (q, r) = DivRem::div_rem(remainder * WORD_RADIX + *limb, divisor);
            if q != 0 || !quotient.is_empty() {
                quotient.append(q);
            }
            remainder = r;
        }
        limbs = quotient;
        while index < end {
            let divisor = if index < 17 {
                radix(index).try_into().unwrap()
            } else {
                135
            };
            let (q, r) = DivRem::div_rem(remainder, divisor);
            digits.append(r.try_into().unwrap());
            remainder = q;
            index += 1;
        }
    }
    // Remaining quotient means the wire integer is at least the product of its radices.
    if !limbs.is_empty() {
        return None;
    }
    Some(digits)
}

pub fn decode(signature: Span<felt252>) -> Option<ParsedSig> {
    let words = unpack_groups(signature)?;
    let bits = words.span();
    let digits = decode_small(bits)?;
    let top = read(bits, OFF_TOP, 80) | (Into::<u32, u128>::into(*digits.at(9)) * pow2(80));
    let r = read(bits, OFF_SALT, 88) | (Into::<u32, u128>::into(*digits.at(15)) * pow2(88));

    let mut ctr = array![];
    let mut nonce = array![];
    let mut auth0_rem = array![];
    let mut layer = 0;
    while layer < 4 {
        ctr.append(*digits.at(layer));
        nonce.append(*digits.at(4 + layer));
        let high: u128 = (*digits.at(10 + layer)).into();
        auth0_rem.append(read(bits, OFF_CARRY + 104 * layer, 104) | (high * pow2(104)));
        layer += 1;
    }
    nonce.append(*digits.at(8));

    let mut chains = array![];
    let locations = CHAIN_READ;
    let locations = locations.span();
    let mut start = 0;
    let mut cursor = 0;
    let mut mid_low = read(bits, OFF_MID, 64);
    let mut mid_high = read(bits, OFF_MID + 64, 64);
    let mut extra: u32 = *digits.at(14);
    let mut index = 0;
    while index < N_CHAIN_LIKE {
        let (lane, divisor, head, tail, scale) = *locations.at(cursor);
        let offset = start + lane;
        let (first, _) = DivRem::div_rem(*bits.at(offset), divisor);
        let low = (first & head) | ((*bits.at(offset + 1) & tail) * scale);
        cursor += 1;
        if cursor == 31 {
            cursor = 0;
            start += 30;
        }
        let bit = if index < 64 {
            let (q, r) = DivRem::div_rem(mid_low, 2);
            mid_low = q;
            r
        } else if index < 128 {
            let (q, r) = DivRem::div_rem(mid_high, 2);
            mid_high = q;
            r
        } else {
            let (q, r) = DivRem::div_rem(extra, 2);
            extra = q;
            r.into()
        };
        let high: u128 = (*digits.at(16 + index)).into();
        let (carry, high) = DivRem::div_rem(high, 128);
        chains
            .append(
                u256 { low: low | (bit * MERKLE_UNIT) | (high * (2 * MERKLE_UNIT)), high: carry },
            );
        index += 1;
    }

    let mut hi = array![];
    let mut slot = 0;
    while slot < N_MERKLE {
        hi.append(*digits.at(16 + N_CHAIN_LIKE + slot));
        slot += 1;
    }

    Some(ParsedSig { r, ctr, nonce, auth_top_rem: top, auth0_rem, chains, hi, words })
}

fn deep_limit(layer: u32) -> u32 {
    match layer {
        1 => 960,
        3 => 312,
        _ => 512,
    }
}

pub fn shallow(layer: u32, leaf: u32) -> u32 {
    if leaf < deep_limit(layer) {
        0
    } else {
        1
    }
}

pub fn leaf_idx(layer: u32, leaf: u32) -> u32 {
    let deep = deep_limit(layer);
    if leaf < deep {
        leaf
    } else {
        leaf - deep / 2
    }
}

pub fn path_len(layer: u32, leaf: u32) -> u32 {
    (if layer == 1 {
        10
    } else {
        9
    }) - shallow(layer, leaf)
}

fn shape(position: Position) -> u32 {
    let leaves = position.leaves;
    let leaves = leaves.span();
    2 * shallow(1, *leaves.at(1)) + shallow(3, *leaves.at(3))
}

fn slot_layout(position: Position, slot: u32) -> (u32, u32) {
    let slots = PATH_SLOTS;
    let entry = *slots.span().at(shape(position) * N_MERKLE + slot);
    (entry / 32, entry % 32)
}

/// Every valid route uses 36 slots. Their final slot must end at the end of
/// the dedicated path stream, which is the padding check with zero spare bits.
pub fn path_is_canonical(position: Position) -> bool {
    let leaves = position.leaves;
    let leaves = leaves.span();
    let a = *leaves.at(0);
    let b = *leaves.at(1);
    let c = *leaves.at(2);
    let d = *leaves.at(3);
    if a >= 512 || b >= 992 || c >= 512 || d >= 412 {
        return false;
    }
    let packed = Into::<u32, u64>::into(a)
        + Into::<u32, u64>::into(b) * 0x200
        + Into::<u32, u64>::into(c) * 0x80000
        + Into::<u32, u64>::into(d) * 0x10000000;
    let (offset, matched) = slot_layout(position, N_MERKLE - 1);
    let u_log = 4 + shallow(1, b) + shallow(3, d);
    let end = offset + 120 - matched;
    packed == position.packed && position.u_log == u_log && end == STREAM_BITS
}

pub fn sibling(position: Position, sig: @ParsedSig, slot: u32, node: u256) -> u256 {
    let (offset, matched) = slot_layout(position, slot);
    let sent = read(sig.words.span(), OFF_STREAM + offset, 120 - matched);
    let high: u128 = (*sig.hi.at(slot)).into();
    u256 { low: high * MERKLE_UNIT | (sent * pow2(matched)) | (node.low & mask(matched)), high: 0 }
}

pub fn layer_slot(position: Position, layer: u32) -> u32 {
    let leaves = position.leaves;
    let leaves = leaves.span();
    let mut next = 0;
    let mut slot = position.u_log;
    while next < layer {
        slot += path_len(next, *leaves.at(next)) - 1;
        next += 1;
    }
    slot
}

/// Recovers the carried top authentication node before adding its 19 matched low bits.
pub fn top_auth(sig: @ParsedSig, carry: u128) -> Option<u256> {
    if carry >= 108200 {
        return None;
    }
    let node: u256 = (*sig.auth_top_rem * 108200 + carry).wide_mul(0x80000_u128);
    if node < MERKLE_RADIX {
        Some(node)
    } else {
        None
    }
}

/// Recovers a layer's first authentication node using the digest-carried remainder.
pub fn auth0(layer: u32, sig: @ParsedSig, carry: u128) -> Option<u256> {
    let radix: u128 = match layer {
        0 => 45635,
        1 => 53159,
        2 => 45635,
        _ => 54132,
    };
    if carry >= radix {
        return None;
    }
    let node = (*sig.auth0_rem.at(layer)).wide_mul(radix) + carry.into();
    if node < MERKLE_RADIX {
        Some(node)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::decode;

    fn uniform_signature(word: felt252, tail: felt252) -> Array<felt252> {
        let mut signature = array![];
        let mut i: u32 = 0;
        while i < 88 {
            signature.append(word);
            i += 1;
        }
        signature.append(tail);
        signature
    }

    #[test]
    fn rejects_noncanonical_groups_and_radices() {
        assert!(decode(array![].span()).is_none());
        // High bits above the group's byte count cannot be discarded.
        let first = uniform_signature(
            0x100000000000000000000000000000000000000000000000000000000000000, 0,
        );
        assert!(decode(first.span()).is_none());
        let tail = uniform_signature(
            0, 0x1000000000000000000000000000000000000000000000000000000000000,
        );
        assert!(decode(tail.span()).is_none());
        // These groups fit their widths, but exceed the mixed-radix product.
        let excess = uniform_signature(
            0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
            0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
        );
        assert!(decode(excess.span()).is_none());
    }

    #[cfg(feature: "reference_vectors")]
    mod reference {
        use crate::vectors::SIGNATURE;
        use super::super::{
            ParsedSig, Position, auth0, decode, layer_slot, path_is_canonical, sibling, top_auth,
        };

        #[test]
        #[available_gas(100000000)]
        fn matches_reference_fields() {
            // Integer fields calculated from the frozen wire bytes with Python
            // divmod and independent little-endian bit extraction.
            let signature = SIGNATURE;
            let parsed = decode(signature.span()).unwrap();
            assert_eq!(parsed.r, 0xc56c4550769293a9c7221c5d);
            assert_eq!(parsed.ctr, array![0, 0, 0, 0]);
            assert_eq!(parsed.nonce, array![0, 2, 2, 3, 50]);
            assert_eq!(parsed.auth_top_rem, 0x7f2c565a2dc53fc14fd065a);
            assert_eq!(
                parsed.auth0_rem,
                array![
                    0x2befc6842654d0ae81631a039209, 0x8f0e9221f82007f60299429fb940,
                    0x7e0a4ffaf11429f94e552c3bb56a, 0x314ad81f48eef831cc1d7b0f4d0a,
                ],
            );
            assert_eq!(parsed.chains.len(), 133);
            assert_eq!(*parsed.chains.at(0), 0x6a1a2e9fddf3e3e3fab58482edcbcf1b);
            assert_eq!(*parsed.chains.at(15), 0x10506e11b21c2689b6272b0de207522b9);
            assert_eq!(*parsed.chains.at(47), 0xbe3e2161b6a3e981e616a185e486b801);
            assert_eq!(*parsed.chains.at(127), 0x5f56ea263f38d7add90dd92428d93490);
            assert_eq!(*parsed.chains.at(128), 0x5b9ef796236a458e921809a3e4c5d5d4);
            assert_eq!(*parsed.chains.at(132), 0xe4a64c1ec95ca7ae2118ff16d4423956);
            assert_eq!(top_auth(@parsed, 42), Some(0x68fb45b8a95098454036f42439d00000));
            assert_eq!(auth0(1, @parsed, 12345), Some(0x740a1aaacbcac3551d959ed99cfcc8f9));
            assert!(top_auth(@parsed, 108200).is_none());
            assert!(auth0(1, @parsed, 53159).is_none());
        }

        fn check_route(position: Position, sig: @ParsedSig, starts: [u32; 4], expected: felt252) {
            assert!(path_is_canonical(position));
            let mut layer = 0;
            while layer < 4 {
                assert_eq!(layer_slot(position, layer), *starts.span().at(layer));
                layer += 1;
            }
            let mut slot = 0;
            let mut fingerprint = 0;
            while slot < 36 {
                let node = sibling(position, sig, slot, 0x4ff);
                assert_eq!(node.high, 0);
                fingerprint = fingerprint * 65537 + node.low.into();
                slot += 1;
            }
            assert_eq!(fingerprint, expected);
        }

        #[test]
        #[available_gas(100000000)]
        fn matches_reference_paths_in_all_routes() {
            let signature = SIGNATURE;
            let parsed = decode(signature.span()).unwrap();
            check_route(
                Position { leaves: [349, 902, 438, 273], packed: 73512979805, u_log: 4 },
                @parsed,
                [4, 12, 21, 29],
                0x47543f0321c5ffde1dc9df51ab9b6b0614d6863c0609fc074d78a6fa1d6026a,
            );
            check_route(
                Position { leaves: [349, 902, 438, 365], packed: 98209041757, u_log: 5 },
                @parsed,
                [5, 13, 22, 30],
                0x37afca2b5db04133fe6ed29e8549e4e37fb12fca6199b925a6ae856e0902570,
            );
            check_route(
                Position { leaves: [349, 980, 438, 273], packed: 73513019741, u_log: 5 },
                @parsed,
                [5, 13, 21, 29],
                0x29e452aaf6c8820bdb45baceec20a3269166f77a91ba1bc3c13e3f2dd751def,
            );
            check_route(
                Position { leaves: [349, 980, 438, 365], packed: 98209081693, u_log: 6 },
                @parsed,
                [6, 14, 22, 30],
                0x6f00656c6f7cc808f869b82159c16a5bd766349e6259723e80109cde1665b83,
            );
            assert!(
                !path_is_canonical(
                    Position { leaves: [349, 980, 438, 365], packed: 98209081693, u_log: 5 },
                ),
            );
        }
    }
}
