//! The weighted digest decoder from Match/CodeWDig.lean (p60).

use core::num::traits::DivRem;
use crate::codec::Position;
use crate::hash::WORD_BASE;

const O1: u64 = 39;
const O3: u64 = 135;
const RANKS: u64 = 255;
const BASE: u64 = O1 * O3 * RANKS * RANKS * RANKS;
const MID: u64 = RANKS * RANKS * RANKS * RANKS * RANKS * RANKS;
const Q1: u64 = 0x4000000000000 / BASE;
const Q2: u64 = 0x4000000000000000 / MID;
const Q3: u64 = 0x8000000000000000 / MID;
const CARRY_RANGE: u64 = 108200;
const GATE_LIMIT: u64 = Q1 * Q3 / CARRY_RANGE * CARRY_RANGE;

#[derive(Drop)]
pub struct Digest {
    pub position: Position,
    pub leaves: Array<u32>,
    pub owners: Array<u32>,
    pub ranks: Array<u32>,
    pub carry: u128,
}

// A deep leaf receives five slots and a shallow leaf receives six.
fn pick_leaf(deep: u32, slot: u32) -> u32 {
    if slot < 5 * deep {
        slot / 5
    } else {
        deep + (slot - 5 * deep) / 6
    }
}

fn position(raw: u128, f1: u64) -> Position {
    let v1: u32 = (raw / 0x40000 % 128).try_into().unwrap();
    let v3: u32 = (raw / 0x2000000 % 16).try_into().unwrap();
    let high1: u32 = (f1 % O1).try_into().unwrap();
    let high3: u32 = (f1 / O1 % O3).try_into().unwrap();
    let leaf0: u32 = (raw % 512).try_into().unwrap();
    let leaf1 = pick_leaf(960, v1 + 128 * high1);
    let leaf2: u32 = (raw / 512 % 512).try_into().unwrap();
    let leaf3 = pick_leaf(312, v3 + 16 * high3);
    let l0: u64 = leaf0.into();
    let l1: u64 = leaf1.into();
    let l2: u64 = leaf2.into();
    let l3: u64 = leaf3.into();
    Position {
        leaves: [leaf0, leaf1, leaf2, leaf3],
        packed: l0 + 512 * l1 + 0x80000 * l2 + 0x10000000 * l3,
        u_log: 4 + (if leaf1 >= 960 {
            1
        } else {
            0
        }) + (if leaf3 >= 312 {
            1
        } else {
            0
        }),
    }
}

fn few_time_route(raw: u128, u_log: u32) -> (Array<u32>, Array<u32>) {
    let route: u64 = (raw / 0x20000000).try_into().unwrap();
    let owners_at_root = match u_log {
        4 => 16,
        5 => 32,
        _ => 64,
    };
    let mut owner: u32 = (route % owners_at_root).try_into().unwrap();
    let mut remaining = route / 64;
    let mut leaves: Array<u32> = array![];
    let mut owners: Array<u32> = array![];
    let mut round: u32 = 0;
    while round < 15 {
        let radix: u32 = if round < 2 {
            16
        } else if round < 14 {
            8
        } else {
            4
        };
        let radix64: u64 = radix.into();
        let (next, leaf) = DivRem::div_rem(remaining, radix64.try_into().unwrap());
        let leaf: u32 = leaf.try_into().unwrap();
        owners.append(owner);
        leaves.append(leaf);
        owner = (owner * radix + leaf) % 512;
        remaining = next;
        round += 1;
    }
    (leaves, owners)
}

fn few_time_ranks(f1: u64, mut f2: u64, mut f3: u64) -> Array<u32> {
    let (upper1, rank0) = DivRem::div_rem(f1 / (O1 * O3), 255);
    let (rank14, rank1) = DivRem::div_rem(upper1, 255);
    let mut ranks: Array<u32> = array![rank0.try_into().unwrap(), rank1.try_into().unwrap()];
    let mut mid: u32 = 0;
    while mid < 6 {
        let (next, rank) = DivRem::div_rem(f2, 255);
        ranks.append(rank.try_into().unwrap());
        f2 = next;
        mid += 1;
    }
    mid = 0;
    while mid < 6 {
        let (next, rank) = DivRem::div_rem(f3, 255);
        ranks.append(rank.try_into().unwrap());
        f3 = next;
        mid += 1;
    }
    ranks.append((rank14 % RANKS).try_into().unwrap());
    ranks
}

pub fn decode_digest(answer: u256) -> Option<Digest> {
    let (w1, w0) = DivRem::div_rem(answer.low, 0x10000000000000000);
    let (w3, w2) = DivRem::div_rem(answer.high, 0x10000000000000000);
    let (f1, low1) = DivRem::div_rem(w1, 0x4000);
    let (f2, low2) = DivRem::div_rem(w2, 4);
    let (f3, low3) = DivRem::div_rem(w3, 2);
    let f1: u64 = f1.try_into().unwrap();
    let f2: u64 = f2.try_into().unwrap();
    let f3: u64 = f3.try_into().unwrap();
    let gate = (f1 / BASE) * Q3 + f3 / MID;
    if f1 >= Q1 * BASE || f2 >= Q2 * MID || f3 >= Q3 * MID || gate >= GATE_LIMIT {
        return None;
    }
    let raw = w0 + WORD_BASE * (low1 + 0x4000 * (low2 + 4 * low3));
    let position = position(raw, f1);
    let (leaves, owners) = few_time_route(raw, position.u_log);
    let ranks = few_time_ranks(f1, f2, f3);
    Some(Digest { position, leaves, owners, ranks, carry: (gate % CARRY_RANGE).into() })
}
