//! A shared ABI with an explicit storage layout selected at build time.

#[starknet::interface]
trait ICounter<TState> {
    /// Read the current value in constant time and space.
    fn get(self: @TState) -> felt252;
    /// Add to the counter in the Stark field and emit the new value in constant time and space.
    fn increment(ref self: TState, by: felt252) -> felt252;
    /// Attempt a write and revert in constant time and space.
    fn increment_and_revert(ref self: TState, by: felt252);
    /// Write and read one slot, optionally reverting, in constant time and space.
    fn write_read(ref self: TState, value: felt252, revert_after: felt252) -> felt252;
}

#[starknet::contract]
mod Counter {
    #[cfg(not(feature: "starknet"))]
    use starknet::SyscallResultTrait;
    #[cfg(feature: "starknet")]
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    #[cfg(not(feature: "starknet"))]
    use starknet::storage_access::{
        StorageAddress, storage_address_from_base, storage_base_address_const,
    };
    #[cfg(not(feature: "starknet"))]
    use starknet::syscalls::{storage_read_syscall, storage_write_syscall};

    #[storage]
    struct Storage {
        #[cfg(feature: "starknet")]
        value: felt252,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Incremented: Incremented,
    }

    #[derive(Drop, starknet::Event)]
    struct Incremented {
        by: felt252,
        value: felt252,
    }

    #[abi(embed_v0)]
    impl CounterImpl of super::ICounter<ContractState> {
        fn get(self: @ContractState) -> felt252 {
            read(self)
        }

        fn increment(ref self: ContractState, by: felt252) -> felt252 {
            let value = read(@self) + by;
            write(ref self, value);
            self.emit(Incremented { by, value });
            value
        }

        fn increment_and_revert(ref self: ContractState, by: felt252) {
            let value = read(@self) + by;
            write(ref self, value);
            core::panic_with_felt252('COUNTER_REVERT');
        }

        fn write_read(ref self: ContractState, value: felt252, revert_after: felt252) -> felt252 {
            write(ref self, value);
            let observed = read(@self);
            assert(observed == value, 'COUNTER_READ_AFTER_WRITE');
            assert(revert_after == 0, 'COUNTER_REVERT');
            observed
        }
    }

    #[cfg(feature: "starknet")]
    fn read(self: @ContractState) -> felt252 {
        self.value.read()
    }

    #[cfg(feature: "starknet")]
    fn write(ref self: ContractState, value: felt252) {
        self.value.write(value);
    }

    #[cfg(not(feature: "starknet"))]
    fn read(_self: @ContractState) -> felt252 {
        storage_read_syscall(0, counter_slot()).unwrap_syscall()
    }

    #[cfg(not(feature: "starknet"))]
    fn write(ref _self: ContractState, value: felt252) {
        storage_write_syscall(0, counter_slot(), value).unwrap_syscall()
    }

    // PVID role 4 of Counter.value with an empty key list.
    #[cfg(feature: "blake2s")]
    fn counter_slot() -> StorageAddress {
        storage_address_from_base(
            storage_base_address_const::<
                0x01c38c52802a92f474348e47fd871873cce360442b7303deed1bc0a83705ac7b,
            >(),
        )
    }

    #[cfg(feature: "blake3")]
    fn counter_slot() -> StorageAddress {
        storage_address_from_base(
            storage_base_address_const::<
                0x03c591e43ea84bef95d53954000c922b323ae3d8886c212502141b9c653efe1a,
            >(),
        )
    }
}

#[cfg(test)]
mod tests;
