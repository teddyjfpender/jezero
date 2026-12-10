#[starknet::interface]
pub trait IStorageMaps<T> {
    fn set_single(ref self: T, key: felt252, value: felt252);
    fn set_nested(ref self: T, group: felt252, key: felt252, value: felt252);
    fn set_text(ref self: T, key: ByteArray, value: felt252);
    fn get_single(self: @T, key: felt252) -> felt252;
    fn get_nested(self: @T, group: felt252, key: felt252) -> felt252;
    fn get_text(self: @T, key: ByteArray) -> felt252;
}

#[starknet::contract]
pub mod StorageMaps {
    use core::hash::{Hash, HashStateTrait};
    use core::pedersen::HashState;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePathEntry};

    #[derive(Drop)]
    struct ByteArrayKey {
        bytes: ByteArray,
    }

    // Hash the declared key preimage in the same field order as Cairo ByteArray calldata.
    impl ByteArrayKeyHash of Hash<ByteArrayKey, HashState> {
        fn update_state(mut state: HashState, value: ByteArrayKey) -> HashState {
            let mut words = array![];
            Serde::serialize(@value.bytes, ref words);
            for word in words {
                state = state.update(word);
            }
            state
        }
    }

    #[storage]
    struct Storage {
        single: Map<felt252, felt252>,
        nested: Map<felt252, Map<felt252, felt252>>,
        text: Map<ByteArrayKey, felt252>,
    }

    #[abi(embed_v0)]
    impl StorageMapsImpl of super::IStorageMaps<ContractState> {
        fn set_single(ref self: ContractState, key: felt252, value: felt252) {
            self.single.write(key, value);
        }

        fn set_nested(ref self: ContractState, group: felt252, key: felt252, value: felt252) {
            self.nested.entry(group).write(key, value);
        }

        fn set_text(ref self: ContractState, key: ByteArray, value: felt252) {
            self.text.write(ByteArrayKey { bytes: key }, value);
        }

        fn get_single(self: @ContractState, key: felt252) -> felt252 {
            self.single.read(key)
        }

        fn get_nested(self: @ContractState, group: felt252, key: felt252) -> felt252 {
            self.nested.entry(group).read(key)
        }

        fn get_text(self: @ContractState, key: ByteArray) -> felt252 {
            self.text.read(ByteArrayKey { bytes: key })
        }
    }
}
