//! Interpreter for the RV64IM subset used by the pinned SHRINCS Golf verifier.

use core::dict::Felt252Dict;
use core::integer::u128_byte_reverse;
use core::num::traits::{WideMul, WrappingAdd, WrappingSub};
use core::sha256::compute_sha256_u32_array;

const CODE_BASE: u64 = 0x1000;
const MEMORY_BYTES: u64 = 0x1000000;
const CYCLE_LIMIT: u64 = 551600;
const U64_MAX: u64 = 0xffffffffffffffff;
const LIMB_BASE: u128 = 0x10000000000000000;

#[derive(Destruct)]
pub struct Machine {
    memory: Felt252Dict<u64>,
    registers: Felt252Dict<u64>,
}

/// Starts with zero data memory and zero registers. The caller installs the image and stack.
pub fn new() -> Machine {
    Machine { memory: Default::default(), registers: Default::default() }
}

fn in_memory(address: u64, size: u64) -> bool {
    size <= MEMORY_BYTES && address <= MEMORY_BYTES - size
}

fn aligned_word(address: u64) -> bool {
    (address & 7) == 0 && in_memory(address, 8)
}

/// Initializes an aligned 64-bit word in constant time and space.
pub fn put_word(ref self: Machine, address: u64, value: u64) {
    assert(aligned_word(address), 'RV64_WORD_ADDRESS');
    self.memory.insert(address.into(), value);
}

/// Initializes one byte without changing its neighbors.
pub fn put_byte(ref self: Machine, address: u64, value: u8) {
    assert(in_memory(address, 1), 'RV64_BYTE_ADDRESS');
    store_byte(ref self, address, value.into());
}

/// Initializes one register. Writes to x0 have no effect.
pub fn put_reg(ref self: Machine, index: u32, value: u64) {
    assert(index < 32, 'RV64_REGISTER');
    set_register(ref self, index, value);
}

/// Reverses the byte order of a single word in constant time and space.
pub fn reverse64(value: u64) -> u64 {
    (u128_byte_reverse(value.into()) / LIMB_BASE).try_into().unwrap()
}

fn register(ref self: Machine, index: u32) -> u64 {
    if index == 0 {
        0
    } else {
        self.registers.get(index.into())
    }
}

fn set_register(ref self: Machine, index: u32, value: u64) {
    if index != 0 {
        self.registers.insert(index.into(), value);
    }
}

// All callers constrain the shift to 0..63. The factors in each group fit in a u64.
fn shift_factor(amount: u64) -> u64 {
    let low: u64 = match amount & 7 {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        5 => 32,
        6 => 64,
        _ => 128,
    };
    let high: u64 = match amount / 8 {
        0 => 1,
        1 => 0x100,
        2 => 0x10000,
        3 => 0x1000000,
        4 => 0x100000000,
        5 => 0x10000000000,
        6 => 0x1000000000000,
        _ => 0x100000000000000,
    };
    low * high
}

fn load_byte(ref self: Machine, address: u64) -> u64 {
    let word = self.memory.get((address & (U64_MAX - 7)).into());
    (word / shift_factor((address & 7) * 8)) & 0xff
}

fn store_byte(ref self: Machine, address: u64, value: u64) {
    let base: felt252 = (address & (U64_MAX - 7)).into();
    let shift = shift_factor((address & 7) * 8);
    let current = self.memory.get(base);
    let retained = current & (U64_MAX ^ (0xff * shift));
    self.memory.insert(base, retained | ((value & 0xff) * shift));
}

fn sign_extend(value: u64, width: u64) -> u64 {
    if value >= width / 2 {
        value.wrapping_sub(width)
    } else {
        value
    }
}

fn signed_less(left: u64, right: u64) -> bool {
    (left ^ 0x8000000000000000) < (right ^ 0x8000000000000000)
}

fn bit_result(value: bool) -> u64 {
    if value {
        1
    } else {
        0
    }
}

fn shift_left(value: u64, shift: u64) -> u64 {
    (value.wide_mul(shift_factor(shift & 63)) % LIMB_BASE).try_into().unwrap()
}

fn immediate_op(insn: u32, funct: u32, left: u64) -> Option<u64> {
    let immediate = sign_extend((insn / 0x100000).into(), 0x1000);
    let value = match funct {
        0 => left.wrapping_add(immediate),
        1 => {
            if insn / 0x4000000 != 0 {
                return None;
            }
            shift_left(left, immediate)
        },
        3 => bit_result(left < immediate),
        4 => left ^ immediate,
        5 => {
            if insn / 0x4000000 != 0 {
                return None;
            }
            left / shift_factor(immediate & 63)
        },
        6 => left | immediate,
        7 => left & immediate,
        _ => { return None; },
    };
    Some(value)
}

fn arithmetic_op(upper: u32, funct: u32, left: u64, right: u64) -> Option<u64> {
    let value = match upper {
        0 => match funct {
            0 => left.wrapping_add(right),
            1 => shift_left(left, right),
            3 => bit_result(left < right),
            5 => left / shift_factor(right & 63),
            6 => left | right,
            7 => left & right,
            _ => { return None; },
        },
        1 => match funct {
            0 => (left.wide_mul(right) % LIMB_BASE).try_into().unwrap(),
            3 => (left.wide_mul(right) / LIMB_BASE).try_into().unwrap(),
            5 => if right == 0 {
                U64_MAX
            } else {
                left / right
            },
            7 => if right == 0 {
                left
            } else {
                left % right
            },
            _ => { return None; },
        },
        32 => {
            if funct != 0 {
                return None;
            }
            left.wrapping_sub(right)
        },
        _ => { return None; },
    };
    Some(value)
}

fn branch(insn: u32, funct: u32, left: u64, right: u64, pc: u64) -> Option<u64> {
    let taken = match funct {
        0 => left == right,
        1 => left != right,
        4 => signed_less(left, right),
        5 => !signed_less(left, right),
        6 => left < right,
        7 => left >= right,
        _ => { return None; },
    };
    if !taken {
        return Some(pc + 4);
    }
    let offset: u64 = ((insn / 0x80000000) * 4096
        + ((insn / 128) & 1) * 2048
        + ((insn / 0x2000000) & 63) * 32
        + ((insn / 256) & 15) * 2)
        .into();
    Some(pc.wrapping_add(sign_extend(offset, 0x2000)))
}

fn load(ref self: Machine, funct: u32, address: u64) -> Option<u64> {
    match funct {
        0 |
        4 => {
            if !in_memory(address, 1) {
                return None;
            }
            let value = load_byte(ref self, address);
            Some(if funct == 0 {
                sign_extend(value, 256)
            } else {
                value
            })
        },
        3 => {
            if !aligned_word(address) {
                return None;
            }
            Some(self.memory.get(address.into()))
        },
        _ => None,
    }
}

fn store(ref self: Machine, funct: u32, address: u64, value: u64) -> bool {
    match funct {
        0 => {
            if !in_memory(address, 1) {
                return false;
            }
            store_byte(ref self, address, value);
        },
        3 => {
            if !aligned_word(address) {
                return false;
            }
            self.memory.insert(address.into(), value);
        },
        _ => { return false; },
    }
    true
}

fn step(ref self: Machine, insn: u32, opcode: u32, pc: u64) -> Option<u64> {
    let destination = (insn / 128) & 31;
    let funct = (insn / 4096) & 7;
    let left = register(ref self, (insn / 0x8000) & 31);
    let next = pc + 4;
    let computed = match opcode {
        0x03 => {
            let offset = sign_extend((insn / 0x100000).into(), 0x1000);
            load(ref self, funct, left.wrapping_add(offset))?
        },
        0x13 => immediate_op(insn, funct, left)?,
        0x23 => {
            let raw_offset = (insn / 0x2000000) * 32 + destination;
            let address = left.wrapping_add(sign_extend(raw_offset.into(), 0x1000));
            let right = register(ref self, (insn / 0x100000) & 31);
            if !store(ref self, funct, address, right) {
                return None;
            }
            return Some(next);
        },
        0x33 => {
            let right = register(ref self, (insn / 0x100000) & 31);
            arithmetic_op(insn / 0x2000000, funct, left, right)?
        },
        0x37 => sign_extend((insn & 0xfffff000).into(), 0x100000000),
        0x63 => {
            let right = register(ref self, (insn / 0x100000) & 31);
            return branch(insn, funct, left, right, pc);
        },
        0x67 => {
            if funct != 0 {
                return None;
            }
            let offset = sign_extend((insn / 0x100000).into(), 0x1000);
            set_register(ref self, destination, next);
            return Some(left.wrapping_add(offset) & (U64_MAX - 1));
        },
        0x6f => {
            let offset: u64 = ((insn / 0x80000000) * 0x100000
                + ((insn / 0x1000) & 255) * 0x1000
                + ((insn / 0x100000) & 1) * 0x800
                + ((insn / 0x200000) & 1023) * 2)
                .into();
            set_register(ref self, destination, next);
            return Some(pc.wrapping_add(sign_extend(offset, 0x200000)));
        },
        _ => { return None; },
    };
    set_register(ref self, destination, computed);
    Some(next)
}

fn hash_word(high: u32, low: u32) -> u64 {
    let upper: u64 = high.into();
    reverse64(upper * 0x100000000 + low.into())
}

fn hash(ref self: Machine, input: u64, output: u64, size: u64) {
    let mut words: Array<u32> = array![];
    let end = input + size;
    let mut address = input;
    // Consume all of the input before writing any part of the answer, including overlap.
    while address != end {
        let word = reverse64(self.memory.get(address.into()));
        words.append((word / 0x100000000).try_into().unwrap());
        words.append((word & 0xffffffff).try_into().unwrap());
        address += 8;
    }
    let [a, b, c, d, e, f, g, h] = compute_sha256_u32_array(words, 0, 0);
    self.memory.insert(output.into(), hash_word(a, b));
    self.memory.insert((output + 8).into(), hash_word(c, d));
    self.memory.insert((output + 16).into(), hash_word(e, f));
    self.memory.insert((output + 24).into(), hash_word(g, h));
}

/// Runs the immutable image up to the claimed cycle ceiling. An invalid instruction,
/// invalid memory access, or nonzero exit rejects the signature.
pub fn run(ref self: Machine, code: Span<u32>) -> bool {
    let mut pc = CODE_BASE;
    let mut remaining = CYCLE_LIMIT;
    let count: u64 = code.len().into();
    while remaining != 0 {
        if pc < CODE_BASE || (pc & 3) != 0 {
            return false;
        }
        let index = (pc - CODE_BASE) / 4;
        if index >= count {
            return false;
        }
        let insn = *code.at(index.try_into().unwrap());
        if insn == 0x73 {
            let service = register(ref self, 5);
            let input = register(ref self, 10);
            if service == 1 {
                return input == 0;
            }
            if service != 0 {
                return false;
            }
            let size = register(ref self, 11);
            let output = register(ref self, 12);
            if (input & 7) != 0
                || (output & 7) != 0
                || size == 0
                || (size & 63) != 0
                || !in_memory(input, size)
                || !in_memory(output, 32) {
                return false;
            }
            let charge = 130 * (size / 64);
            if charge > remaining {
                return false;
            }
            remaining -= charge;
            hash(ref self, input, output, size);
            pc += 4;
        } else {
            let opcode = insn & 127;
            let charge = if opcode == 0x33 && insn / 0x2000000 == 1 {
                4
            } else {
                1
            };
            if charge > remaining {
                return false;
            }
            remaining -= charge;
            match step(ref self, insn, opcode, pc) {
                Some(next) => pc = next,
                None => { return false; },
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use core::dict::Felt252DictTrait;
    use super::{CYCLE_LIMIT, U64_MAX, new, put_byte, put_reg, put_word, register, run};

    #[test]
    #[available_gas(100000000)]
    fn loads_and_stores_little_endian_words() {
        let mut state = new();
        put_word(ref state, 0, 0x0123456789abcdef);
        put_byte(ref state, 2, 0x08);
        // lb, lbu, ld, sd, sb, ignored write to x0, and successful halt.
        let code = array![
            0x83, 0x00204183, 0x3203, 0x00403423, 0x003004a3, 0xfff00013, 0x00100293, 0x73,
        ];
        assert!(run(ref state, code.span()));
        assert_eq!(register(ref state, 0), 0);
        assert_eq!(register(ref state, 1), 0xffffffffffffffef);
        assert_eq!(register(ref state, 3), 8);
        assert_eq!(register(ref state, 4), 0x012345678908cdef);
        assert_eq!(state.memory.get(8), 0x01234567890808ef);
    }

    #[test]
    #[available_gas(100000000)]
    fn applies_rv64_unsigned_division_and_shift_edges() {
        let mut state = new();
        put_reg(ref state, 2, U64_MAX);
        put_reg(ref state, 3, 1);
        // divu by zero, remu by zero, high product, shift masked to six bits, and halt.
        let code = array![0x02015633, 0x020176b3, 0x02213733, 0x002197b3, 0x00100293, 0x73];
        assert!(run(ref state, code.span()));
        assert_eq!(register(ref state, 12), U64_MAX);
        assert_eq!(register(ref state, 13), U64_MAX);
        assert_eq!(register(ref state, 14), U64_MAX - 1);
        assert_eq!(register(ref state, 15), 0x8000000000000000);
    }

    #[test]
    #[available_gas(100000000)]
    fn hashes_overlapping_buffers_and_refuses_invalid_limits() {
        let mut state = new();
        put_reg(ref state, 11, 64);
        let code = array![0x73, 0x00100293, 0x73];
        assert!(run(ref state, code.span()));
        assert_eq!(state.memory.get(0), 0x30206ad142fda5f5);
        assert_eq!(state.memory.get(8), 0x9b9709d36eef9827);
        assert_eq!(state.memory.get(16), 0xe8f0d920233d0043);
        assert_eq!(state.memory.get(24), 0x4bfb5927a93198ea);

        put_reg(ref state, 5, 0);
        put_reg(ref state, 11, (CYCLE_LIMIT / 130 + 1) * 64);
        assert!(!run(ref state, code.span()));
        put_reg(ref state, 11, 64);
        put_reg(ref state, 10, 1);
        assert!(!run(ref state, code.span()));
        // Unaligned load and a jump to an unaligned instruction address.
        assert!(!run(ref state, array![0x00103203].span()));
        assert!(!run(ref state, array![0x0020006f].span()));
    }
}
