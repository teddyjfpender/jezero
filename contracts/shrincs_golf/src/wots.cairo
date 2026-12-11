//! Exact hypertree WOTS rank decoding from Match/SkelCodec.lean.

use core::num::traits::DivRem;

mod wots_table;
use wots_table::{CDF_43, CDF_54, ROW_OFFSETS_43, ROW_OFFSETS_54, SPLIT_0, SPLIT_1, SPLIT_3};

const WORD_RADIX_0: u128 = 3932138059078085353945536883126920;
const WORD_RADIX_1: u128 = 3375594372784055822939621682083396;
const WORD_RADIX_3: u128 = 3314937321959258818499682779276580;
const HIT_COUNT: u128 = 124275;

#[derive(Copy, Drop)]
struct Counts {
    width: u32,
    offsets: Span<u32>,
    prefix: Span<u64>,
}

#[inline(always)]
fn cdf(table: Counts, size: u32, sum: u32) -> u64 {
    let maximum = size * (table.width - 1);
    *table.prefix.at(*table.offsets.at(size) + core::cmp::min(sum, maximum))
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
    let digit_max = table.width - 1;
    while size != 1 {
        size -= 1;
        let row = *table.offsets.at(size);
        let max_tail = size * digit_max;
        let prefix = *table.prefix.at(row + core::cmp::min(sum, max_tail));
        let target = prefix - rank;
        let mut low = if sum > max_tail {
            sum - max_tail
        } else {
            0
        };
        let mut high = core::cmp::min(sum, digit_max);
        // Restrict the search to feasible digits. At each midpoint the tail
        // is between 0 and max_tail, so direct indexing needs no clamp.
        while low != high {
            let mid = (low + high) / 2;
            let tail = *table.prefix.at(row + sum - mid - 1);
            if tail < target {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        sum -= low;
        rank = *table.prefix.at(row + sum) - target;
        digits.append(low);
    }
    digits.append(sum);
}

fn unrank(
    table: Counts, left: u32, right: u32, sum: u32, rank: u128, splits: Span<u128>,
) -> Option<Array<u32>> {
    if rank >= *splits.at(sum) {
        return None;
    }
    // Select the first split whose cumulative count exceeds the rank.
    let mut low = 0;
    let mut high = sum;
    while low != high {
        let middle = (low + high) / 2;
        if rank < *splits.at(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    let left_sum = low;
    let offset = if left_sum == 0 {
        0
    } else {
        *splits.at(left_sum - 1)
    };
    let right_count: u128 = count(table, right, sum - left_sum).into();
    let (left_rank, right_rank) = DivRem::div_rem(rank - offset, right_count.try_into().unwrap());
    let mut digits = array![];
    unrank_half(table, left, left_sum, left_rank.try_into().unwrap(), ref digits);
    unrank_half(table, right, sum - left_sum, right_rank.try_into().unwrap(), ref digits);
    Some(digits)
}

fn wots_digits(layer: u32, rank: u128) -> Option<Array<u32>> {
    if layer == 0 || layer == 2 {
        let offsets = ROW_OFFSETS_54;
        let prefix = CDF_54;
        let splits = SPLIT_0;
        unrank(
            Counts { width: 54, offsets: offsets.span(), prefix: prefix.span() },
            11,
            10,
            444,
            rank,
            splits.span(),
        )
    } else {
        let offsets = ROW_OFFSETS_43;
        let prefix = CDF_43;
        let table = Counts { width: 43, offsets: offsets.span(), prefix: prefix.span() };
        if layer == 1 {
            let splits = SPLIT_1;
            unrank(table, 11, 11, 400, rank, splits.span())
        } else {
            let splits = SPLIT_3;
            unrank(table, 11, 11, 399, rank, splits.span())
        }
    }
}

/// Decode the low 144 bits of the digest into the layer word and carry.
pub(crate) fn decode_wots(layer: u32, digest: u256) -> Option<(Array<u32>, u128)> {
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
