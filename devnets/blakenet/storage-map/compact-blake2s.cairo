use core::blake::{blake2s_compress, blake2s_finalize};
use core::num::traits::DivRem;
use starknet::storage_access::{
    StorageAddress, storage_address_from_base, storage_base_address_from_felt252,
};

fn reverse(word: u32) -> u32 {
    let base: NonZero<u32> = 256_u32.try_into().unwrap();
    let (word, a) = DivRem::div_rem(word, base);
    let (word, b) = DivRem::div_rem(word, base);
    let (d, c) = DivRem::div_rem(word, base);
    a * 16777216 + b * 65536 + c * 256 + d
}

/// Hash the two exact role-4 blocks for one u32 key in constant time and space.
fn slot(key: u32) -> StorageAddress {
    let iv = BoxTrait::new(
        [
            0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
            0x5BE0CD19,
        ],
    );
    // PVID role 4, KeyedMap.values, a one-key count, and the first 12 key bytes.
    let first = BoxTrait::new(
        [
            0x44495650, 0x53500100, 0x1004354, 0x20000200, 0x1000001, 0x4, 0x0, 0x79654b0f,
            0x614d6465, 0x61762e70, 0x7365756c, 0x0, 0x1000000, 0x0, 0x0, 0x0,
        ],
    );
    let cv = blake2s_compress(iv, 64, first);
    // The 32-byte big-endian key has 16 more zero bytes before its u32 value.
    let second = BoxTrait::new([0, 0, 0, 0, reverse(key), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let [a, b, c, d, e, f, g, h] = blake2s_finalize(cv, 84, second).unbox();
    // Keep two bits from the first digest byte and fold the rest in big-endian order.
    let (head, _) = DivRem::div_rem(a, 256_u32.try_into().unwrap());
    let (_, masked) = DivRem::div_rem(a, 4_u32.try_into().unwrap());
    let first = reverse(head * 256 + masked);
    let result: felt252 = first.into();
    let next: felt252 = reverse(b).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(c).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(d).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(e).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(f).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(g).into();
    let result = result * 0x100000000 + next;
    let next: felt252 = reverse(h).into();
    let result = result * 0x100000000 + next;
    storage_address_from_base(storage_base_address_from_felt252(result))
}

#[starknet::interface]
trait IKeyedMap<TState> {
    /// Write a keyed felt in constant time and space.
    fn set(ref self: TState, key: u32, value: felt252);
}

#[starknet::contract]
mod KeyedMap {
    use starknet::SyscallResultTrait;
    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl KeyedStorage of super::IKeyedMap<ContractState> {
        fn set(ref self: ContractState, key: u32, value: felt252) {
            starknet::syscalls::storage_write_syscall(0, super::slot(key), value).unwrap_syscall();
        }
    }
}

#[cfg(test)]
#[test]
#[available_gas(1000000000)]
fn matches_two_independent_pvid_keys() {
    let first: felt252 = slot(23).into();
    let second: felt252 = slot(47).into();
    assert_eq!(first, 0x154f8968da87110b0cc3717d44a9556fc064a30dfe61b1206aec8c41078752d);
    assert_eq!(second, 0x27e8c96e45e007ec26f2d1fa441a808371808c10ef1fa89fd61c34b163b24);
}
