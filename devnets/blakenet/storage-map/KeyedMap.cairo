use starknet::storage_access::{StorageAddress, storage_address_from_base};

#[cfg(feature: "blake2s")]
const SUITE: u8 = 2;
#[cfg(feature: "blake3")]
const SUITE: u8 = 1;

/// Derive one role-4 address from a felt key in constant time and space.
fn slot(key: felt252) -> StorageAddress {
    storage_address_from_base(pq_storage::slot(SUITE, @"KeyedMap.values", [key].span()))
}

#[starknet::interface]
trait IKeyedMap<TState> {
    /// Write a keyed felt in constant time and space.
    fn set(ref self: TState, key: felt252, value: felt252);
}

#[starknet::contract]
mod KeyedMap {
    use starknet::SyscallResultTrait;
    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl KeyedStorage of super::IKeyedMap<ContractState> {
        fn set(ref self: ContractState, key: felt252, value: felt252) {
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
    if SUITE == 2 {
        assert_eq!(first, 0x154f8968da87110b0cc3717d44a9556fc064a30dfe61b1206aec8c41078752d);
        assert_eq!(second, 0x27e8c96e45e007ec26f2d1fa441a808371808c10ef1fa89fd61c34b163b24);
    } else {
        assert_eq!(first, 0x31845e740475724f59b79b3283ed999129bf7f562460e099cc0fd4fec0b4ea6);
        assert_eq!(second, 0x3de568d47bb121c2d00192ae87b2a35db2beace678c7508482d5bc00772048b);
    }
}
