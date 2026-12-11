//! SHA-256 instantiation of the contest's abstract HASH interface.
use core::integer::u128_byte_reverse;
use core::num::traits::DivRem;
use crate::image::{CODE, DATA};
use crate::machine::{Machine, new, put_byte, put_reg, put_word, run};

const DATA_BASE: u64 = 0xfffdc0;
const KEY_OFFSET: u64 = 32;
const MESSAGE_OFFSET: u64 = 48;
const SIGNATURE_OFFSET: u64 = 80;
const SIGNATURE_FELTS: usize = 89;
const SIGNATURE_BYTES: u64 = 2758;
const HIGH_BYTE: u128 = 0x1000000000000000000000000000000;

fn write_u128_be(ref state: Machine, address: u64, value: u128) {
    let (high, low) = DivRem::div_rem(u128_byte_reverse(value), 0x10000000000000000);
    put_word(ref state, address, low.try_into().unwrap());
    put_word(ref state, address + 8, high.try_into().unwrap());
}

fn write_signature_word(ref state: Machine, address: u64, value: felt252, bytes: u64) -> bool {
    let mut value: u256 = value.into();
    if value.high >= (if bytes == 31 {
        HIGH_BYTE
    } else {
        HIGH_BYTE / 256
    }) {
        return false;
    }
    let mut remaining = bytes;
    while remaining != 0 {
        let (low, byte) = DivRem::div_rem(value.low, 256);
        let (high, carry) = DivRem::div_rem(value.high, 256);
        value = u256 { low: low + carry * HIGH_BYTE, high };
        remaining -= 1;
        put_byte(ref state, address + remaining, byte.try_into().unwrap());
    }
    true
}

/// Signature felts contain successive big-endian groups of 31 bytes, with a 30-byte final group.
pub fn verify(message: u256, public_key: u128, signature: Span<felt252>) -> bool {
    if signature.len() != SIGNATURE_FELTS {
        return false;
    }
    let mut state = new();
    let mut address = DATA_BASE;
    let data = DATA;
    for value in data.span() {
        put_word(ref state, address, *value);
        address += 8;
    }
    put_reg(ref state, 2, DATA_BASE);
    write_u128_be(ref state, KEY_OFFSET, public_key);
    write_u128_be(ref state, MESSAGE_OFFSET, message.high);
    write_u128_be(ref state, MESSAGE_OFFSET + 16, message.low);
    let mut remaining = SIGNATURE_BYTES;
    let mut address = SIGNATURE_OFFSET;
    for group in signature {
        let bytes = if remaining >= 31 {
            31
        } else {
            remaining
        };
        if !write_signature_word(ref state, address, *group, bytes) {
            return false;
        }
        address += bytes;
        remaining -= bytes;
    }
    let code = CODE;
    run(ref state, code.span())
}
