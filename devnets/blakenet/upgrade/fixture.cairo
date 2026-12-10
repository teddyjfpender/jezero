#[starknet::interface]
trait IUpgrade<TState> {
    fn replace(
        ref self: TState, domain: felt252, high: felt252, low: felt252, target: starknet::ClassHash,
    );
}

#[starknet::contract]
mod Original {
    use starknet::SyscallResultTrait;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Upgrade of super::IUpgrade<ContractState> {
        fn replace(
            ref self: ContractState, domain: felt252, high: felt252, low: felt252,
            target: starknet::ClassHash,
        ) {
            let _source = (high, low);
            assert(domain == 'PVID_REPLACE_V1', 'REPLACE_DOMAIN');
            let caller: felt252 = starknet::get_caller_address().into();
            assert(caller == ADMIN_ADDRESS, 'OWNER_ONLY');
            starknet::syscalls::replace_class_syscall(target).unwrap_syscall();
        }
    }
}

#[starknet::interface]
trait IControl<TState> {
    fn add(self: @TState, left: felt252, right: felt252) -> felt252;
    fn add_four(self: @TState, a: felt252, b: felt252, c: felt252, d: felt252) -> felt252;
}

#[starknet::contract]
mod Updated {
    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Control of super::IControl<ContractState> {
        fn add(self: @ContractState, left: felt252, right: felt252) -> felt252 {
            left + right
        }

        fn add_four(self: @ContractState, a: felt252, b: felt252, c: felt252, d: felt252) -> felt252 {
            a + b + c + d
        }
    }
}
