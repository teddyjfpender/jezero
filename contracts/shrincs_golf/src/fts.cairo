//! Direct verification of the pinned 2,758-byte SHRINCS few-time layer.
use core::num::traits::DivRem;
use crate::codec::{ParsedSig, Position, sibling};
use crate::hash::{
    ChainStep, chain_frame, chain_node, chain_state, chain_value, circuit, extend_one, merkle_node,
};

const GUARD: u32 = 3;
const MERGE: u8 = 4;
const NODE: u8 = 5;
const MERKLE: u8 = 6;

// `CodeWBase.lean` defines four weighted rank classes. Enumerate `cwList caps E`
// in lexicographic order, repeat each word with its `roundWt` multiplicity, and
// pack d0 + 16*d1 + 256*d2 + 4096*d3. The final round uses the high byte for d2.
// Each u128 stores eight consecutive words, lowest rank first. Rank 255 is padding.
const ROUND_0: [u128; 32] = [
    0x72007200720081008100810081008100, 0x36003600450045005400540063006300,
    0x18001800180018001800270027002700, 0x71107110801080108010801080101800,
    0x26102610351044105310621062107110, 0x08100810081008100810171017101710,
    0x34204320522061206120702070207020, 0x60306030072007200720162016202520,
    0x06300630153024303330423051305130, 0x05400540144023403240414050405040,
    0x04501350135022503150315040504050, 0x12601260216021603060306030600450,
    0x80018001800180018001036003600360, 0x26013501440153016201620171017101,
    0x08010801080108010801170117012601, 0x16112511341143115211611170117011,
    0x24213321422151216021602107110711, 0x05311431233132314131503106211521,
    0x12512151305104411341224131414041, 0x70020261026111611161206120610351,
    0x16022502340243025202610270027002, 0x24123312421251126012601207020702,
    0x05221422232232224122502206121512, 0x12422142304204321332223231324032,
    0x01620162106210620252115220520342, 0x06031503240333034203510360036003,
    0x40230513141323133213411350130603, 0x03331233213330330423132322233123,
    0x50040063006301531053024311432043, 0x40140504050414042304320441045004,
    0x03241224212430240414131422143114, 0x00000054005401441044023411342034,
];

const ROUND_1: [u128; 32] = [
    0x44102700270027003600360045004500, 0x17101710171026102610351035104410,
    0x07200720072016201620252034204320, 0x41404140063006301530243033304230,
    0x31504050405005400540144023403240, 0x21603060306004500450135022503150,
    0x11702070207003600360126012602160, 0x26013501350144014401027002701170,
    0x25113411431143111701170117012601, 0x33214221071107110711161116112511,
    0x23313231413141310621062115212421, 0x13412241314140414041053105311431,
    0x20612061035112512151305130510441, 0x01710171107110710261026111611161,
    0x16021602250225023402340243024302, 0x06121512241233124212070207020702,
    0x05220522142223223222412241220612, 0x30423042043213322232313240324032,
    0x10620252115220522052034212422142, 0x33034203420300720072016201621062,
    0x32134113411306030603150315032403, 0x22233123402340230513051314132313,
    0x20430333123321333033303304231323, 0x41040063006301531053105302431143,
    0x40144014050405041404230432044104, 0x12242124302430240414131422143114,
    0x00540054014410440234113420340324, 0x04050405130522053105310540054005,
    0x11252025202503151215211530153015, 0x30063006004500450135103510350225,
    0x20162016030603061206120621062106, 0x00000036003601261026102602161116,
];

const ROUNDS_2_TO_13: [u128; 32] = [
    0x05400540054006300630063006300630, 0x03600450045004500450045005400540,
    0x02700270027002700360036003600360, 0x01800180018001800180018002700270,
    0x06210621062106210621062101800180, 0x04410441053105310531053105310621,
    0x03510351035103510351044104410441, 0x01710171017102610261026102610261,
    0x00810081008100810171017101710171, 0x06120612061200810081008100810081,
    0x05220522052205220612061206120612, 0x03420342043204320432043205220522,
    0x01620252025202520252025203420342, 0x00720072007200720162016201620162,
    0x06030603060306030603007200720072, 0x04230513051305130513051305130603,
    0x02430333033303330333042304230423, 0x01530153015301530153024302430243,
    0x05040504006300630063006300630063, 0x04140414041404140504050405040504,
    0x02340234023403240324032403240414, 0x00540054005401440144014401440234,
    0x03150405040504050405040500540054, 0x02250225022502250315031503150315,
    0x00450045004501350135013501350225, 0x03060306030603060306030600450045,
    0x01260126012602160216021602160216, 0x02070036003600360036003601260126,
    0x01170117011702070207020702070207, 0x00270027002700270027011701170117,
    0x01080108010801080108010801080027, 0x00000018001800180018001800180018,
];

const ROUND_14: [u128; 32] = [
    0x11301130122012201220131013101310, 0x0d700e600e600f500f50104010401130,
    0x07d008c009b00aa00b900c800c800d70, 0x11211211121112111301130113011301,
    0x0f410f410f4110311031103111211121, 0x0b810b810c710c710d610d610e510e51,
    0x120205e106d107c108b109a10a910a91, 0x10221022102211121112111212021202,
    0x0d520d520e420e420e420f320f320f32, 0x099209920a820a820b720b720c620c62,
    0x1103110304e205d206c207b208a208a2, 0x0e330f230f230f231013101310131103,
    0x0b630b630c530c530d430d430e330e33, 0x07a307a308930893098309830a730a73,
    0x03e303e304d304d305c305c306b306b3, 0x0d340d340e240e240f140f1410041004,
    0x097409740a640a640b540b540c440c44, 0x05b405b406a406a40794079408840884,
    0x0e150f0502e402e403d403d404c404c4, 0x0a550a550b450b450c350c350d250d25,
    0x06950695078507850875087509650965, 0x02d502d503c503c504b504b505a505a5,
    0x09560a460a460b360c260d1601e501e5, 0x05960686068607760776086608660956,
    0x01d602c602c603b603b604a604a60596, 0x07670767085709470a370b2700e601d6,
    0x03a703a7049704970587058706770677, 0x084800d700d700d701c701c702b702b7,
    0x03980398048804880578057806680758, 0x00c800c800c801b801b801b802a802a8,
    0x02990389038904790479056906590749, 0x000000b900b900b901a901a901a90299,
];

fn rank_word(round: u32, rank: u32) -> u32 {
    assert(rank < 255, 'FTS_RANK');
    let table = match round {
        0 => ROUND_0,
        1 => ROUND_1,
        14 => ROUND_14,
        _ => ROUNDS_2_TO_13,
    };
    let (chunk, offset) = DivRem::div_rem(rank, 8);
    let divisor: u128 = match offset {
        0 => 1,
        1 => 0x10000,
        2 => 0x100000000,
        3 => 0x1000000000000,
        4 => 0x10000000000000000,
        5 => 0x100000000000000000000,
        6 => 0x1000000000000000000000000,
        _ => 0x10000000000000000000000000000,
    };
    (*table.span().at(chunk) / divisor % 0x10000).try_into().unwrap()
}

fn digits(round: u32, rank: u32) -> [u32; 4] {
    let (rest, d0) = DivRem::div_rem(rank_word(round, rank), 16);
    let (rest, d1) = DivRem::div_rem(rest, 16);
    let (d3, d2) = if round == 14 {
        (0, rest)
    } else {
        DivRem::div_rem(rest, 16)
    };
    [d0, d1, d2, d3]
}

fn bgs_address(position: u64, owner: u32) -> u64 {
    let owner: u64 = owner.into();
    position + owner * 0x1000000000000
}

fn ordered(parity: u32, current: u256, other: u256) -> [u256; 2] {
    if parity == 0 {
        [current, other]
    } else {
        [other, current]
    }
}

fn extend_chain(
    round: u32, word1: u64, index: u32, depth: u32, start: u32, end: u32, value: u256,
) -> u256 {
    let mut node = chain_state(value);
    let mut step: ChainStep = start.into();
    let limit: ChainStep = end.into();
    let frame = chain_frame(GUARD, round, word1, index, depth);
    // Only the guard's first step uses radix 143.
    if round == 14 && depth == 2 && step == 0 && limit != 0 {
        node = extend_one(frame, 0, node, true);
        step = 1;
    }
    while step != limit {
        node = extend_one(frame, step, node, false);
        step += 1;
    }
    chain_value(node)
}

fn verify_round(
    position: u64, round: u32, leaf: u32, owner: u32, rank: u32, sig: @ParsedSig, next: [u256; 2],
) -> [u256; 2] {
    let caps: [u32; 4] = match round {
        0 => [4, 6, 8, 8],
        1 => [6, 7, 7, 4],
        14 => [9, 14, 19, 0],
        _ => [8, 8, 6, 0],
    };
    let word1 = bgs_address(position, owner);
    let digits = digits(round, rank);
    let mut node = if round == 14 {
        extend_chain(14, word1, leaf, 2, 19 - *digits.span().at(2), 19, *sig.chains.at(0))
    } else {
        chain_node(circuit(MERGE, round, word1, leaf, 0, 0, next.span()))
    };
    let (levels, offset) = if round < 2 {
        (4, 4 * round)
    } else {
        (if round == 14 {
            2
        } else {
            3
        }, 8 + 3 * (round - 2))
    };
    let mut edges = sig.chains.span().slice(1 + offset, levels);
    let mut depth = levels;
    let mut index = leaf;
    loop {
        depth -= 1;
        let cap = *caps.span().at(depth);
        let digit = *digits.span().at(depth);
        let (parent, parity) = DivRem::div_rem(index, 2);
        let sibling_index = if parity == 0 {
            index + 1
        } else {
            index - 1
        };
        let edge = *edges.pop_back().unwrap();
        let a = extend_chain(round, word1, index, depth, 0, cap, node);
        let b = extend_chain(round, word1, sibling_index, depth, cap - digit, cap, edge);
        let pair = ordered(parity, a, b);
        if depth == 0 {
            break pair;
        }
        node = chain_node(circuit(NODE, round, word1, parent, depth, 0, pair.span()));
        index = parent;
    }
}

/// Recover the ordered pair signed by the bottom hypertree layer.
pub fn verify_fts(
    position: Position, leaves: Span<u32>, owners: Span<u32>, words: Span<u32>, sig: @ParsedSig,
) -> (u256, u256) {
    let mut round = 15;
    let mut pair = [0, 0];
    while round != 0 {
        round -= 1;
        pair =
            verify_round(
                position.packed,
                round,
                *leaves.at(round),
                *owners.at(round),
                *words.at(round),
                sig,
                pair,
            );
    }

    let mut index = *owners.at(0);
    let mut node = merkle_node(
        circuit(NODE, 0, bgs_address(position.packed, index), 0, 0, *sig.nonce.at(4), pair.span()),
    );
    let top = position.u_log - 1;
    let mut height = 0;
    while height != top {
        let (parent, parity) = DivRem::div_rem(index, 2);
        let pair = ordered(parity, node, sibling(position, sig, height, node));
        node = merkle_node(circuit(MERKLE, 0, position.packed, parent, height, 0, pair.span()));
        index = parent;
        height += 1;
    }
    let (_, parity) = DivRem::div_rem(index, 2);
    let [left, right] = ordered(parity, node, sibling(position, sig, top, node));
    (left, right)
}

#[cfg(test)]
mod tests {
    use crate::hash::{chain_node, circuit, step1_node};
    use super::extend_chain;

    #[test]
    fn guard_uses_the_special_radix_only_at_step_zero() {
        let address = 0x1765ba43210;
        let guard = u256 { low: 0x123456789a009900123456789abcd, high: 1 };
        let initial = [guard];
        let first = step1_node(circuit(3, 14, address, 7, 2, 0, initial.span()));
        let after_first = [first];
        let expected = chain_node(circuit(3, 14, address, 7, 2, 1, after_first.span()));
        assert_eq!(extend_chain(14, address, 7, 2, 0, 2, guard), expected);
        assert_eq!(extend_chain(14, address, 7, 2, 1, 2, first), expected);
        assert_eq!(extend_chain(14, address, 7, 2, 0, 0, guard), guard);
    }
}
