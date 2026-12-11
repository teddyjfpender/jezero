//! Experimental Starknet account for the pinned stateless SHRINCS Golf verifier.

use starknet::account::Call;

#[starknet::interface]
pub trait IShrincsGolfAccount<TState> {
    /// Executes an authenticated batch. Time and return-data processing scale with the calls.
    fn __execute__(self: @TState, calls: Array<Call>);
    /// Verifies the protocol's Invoke signature against the stored public key.
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;
    /// Verifies the protocol's Declare signature against the stored public key.
    fn __validate_declare__(self: @TState, class_hash: starknet::ClassHash) -> felt252;
    /// Checks the candidate's fixed-size signature over a caller-supplied Starknet hash.
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;
    /// Reports support for the SRC-5 and SRC-6 interfaces in constant space and time.
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
    /// Reads the 16-byte verification key in constant space and time.
    fn get_public_key(self: @TState) -> u128;
}

#[starknet::contract(account)]
pub mod ShrincsGolfAccount {
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ClassHash, SyscallResultTrait, get_caller_address, get_contract_address, get_tx_info,
    };
    use crate::verifier::verify;

    const QUERY_V3: felt252 = 0x100000000000000000000000000000003;
    const SIGNATURE_FELTS: usize = 89;
    const SRC5: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;
    const SRC6: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;

    #[storage]
    struct Storage {
        public_key: u128,
    }

    /// Stores the immutable 16-byte verification key.
    #[constructor]
    pub(crate) fn constructor(ref self: ContractState, public_key: u128) {
        self.public_key.write(public_key);
    }

    fn assert_protocol_transaction() -> (felt252, Span<felt252>) {
        assert(get_caller_address().is_zero(), 'ACCOUNT_DIRECT_ONLY');
        let tx = get_tx_info().unbox();
        assert(tx.account_contract_address == get_contract_address(), 'ACCOUNT_WRONG_SENDER');
        assert(tx.version == 3 || tx.version == QUERY_V3, 'ACCOUNT_REQUIRES_V3');
        (tx.transaction_hash, tx.signature)
    }

    fn valid_signature(self: @ContractState, hash: felt252, signature: Span<felt252>) -> bool {
        signature.len() == SIGNATURE_FELTS && verify(hash.into(), self.public_key.read(), signature)
    }

    fn validate_transaction(self: @ContractState, context: (felt252, Span<felt252>)) -> felt252 {
        let (hash, signature) = context;
        // The V3 transaction hash commits to the sender, chain, nonce, and payload.
        assert(valid_signature(self, hash, signature), 'ACCOUNT_BAD_SIGNATURE');
        starknet::VALIDATED
    }

    /// Checks the deployed key and the protocol's DeployAccount signature.
    #[external(v0)]
    fn __validate_deploy__(
        self: @ContractState,
        class_hash: ClassHash,
        contract_address_salt: felt252,
        public_key: u128,
    ) -> felt252 {
        let _ = (class_hash, contract_address_salt);
        let tx = assert_protocol_transaction();
        assert(self.public_key.read() == public_key, 'ACCOUNT_WRONG_KEY');
        validate_transaction(self, tx)
    }

    #[abi(embed_v0)]
    pub(crate) impl Account of super::IShrincsGolfAccount<ContractState> {
        fn __execute__(self: @ContractState, calls: Array<Call>) {
            let _ = assert_protocol_transaction();
            // The protocol already authenticated this exact transaction in __validate__.
            for call in calls {
                let _ = call_contract_syscall(call.to, call.selector, call.calldata)
                    .unwrap_syscall();
            }
        }

        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let _ = calls;
            validate_transaction(self, assert_protocol_transaction())
        }

        fn __validate_declare__(self: @ContractState, class_hash: ClassHash) -> felt252 {
            let _ = class_hash;
            validate_transaction(self, assert_protocol_transaction())
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if valid_signature(self, hash, signature.span()) {
                starknet::VALIDATED
            } else {
                0
            }
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == SRC5 || interface_id == SRC6
        }

        fn get_public_key(self: @ContractState) -> u128 {
            self.public_key.read()
        }
    }
}

#[cfg(test)]
mod tests {
    use starknet::testing::{
        set_account_contract_address, set_caller_address, set_contract_address, set_signature,
        set_version,
    };
    use super::ShrincsGolfAccount;

    fn context(
        version: felt252, caller: felt252, sender: felt252,
    ) -> ShrincsGolfAccount::ContractState {
        set_contract_address(42.try_into().unwrap());
        set_caller_address(caller.try_into().unwrap());
        set_account_contract_address(sender.try_into().unwrap());
        set_version(version);
        set_signature(array![].span());
        let mut state = ShrincsGolfAccount::contract_state_for_testing();
        ShrincsGolfAccount::constructor(ref state, 123);
        state
    }

    #[test]
    #[available_gas(10000000)]
    fn accepts_protocol_execution_context_and_rejects_empty_dapp_signature() {
        let state = context(3, 0, 42);
        ShrincsGolfAccount::Account::__execute__(@state, array![]);
        assert_eq!(ShrincsGolfAccount::Account::get_public_key(@state), 123);
        assert_eq!(ShrincsGolfAccount::Account::is_valid_signature(@state, 7, array![]), 0);
        set_version(0x100000000000000000000000000000003);
        ShrincsGolfAccount::Account::__execute__(@state, array![]);
    }

    #[test]
    #[available_gas(10000000)]
    #[should_panic(expected: ('ACCOUNT_DIRECT_ONLY',))]
    fn rejects_forwarded_execution() {
        let state = context(3, 1, 42);
        ShrincsGolfAccount::Account::__execute__(@state, array![]);
    }

    #[test]
    #[available_gas(10000000)]
    #[should_panic(expected: ('ACCOUNT_WRONG_SENDER',))]
    fn rejects_different_protocol_sender() {
        let state = context(3, 0, 43);
        ShrincsGolfAccount::Account::__execute__(@state, array![]);
    }

    #[test]
    #[available_gas(10000000)]
    #[should_panic(expected: ('ACCOUNT_REQUIRES_V3',))]
    fn rejects_legacy_invoke() {
        let state = context(0, 0, 42);
        ShrincsGolfAccount::Account::__execute__(@state, array![]);
    }

    #[test]
    #[available_gas(10000000)]
    #[should_panic(expected: ('ACCOUNT_BAD_SIGNATURE',))]
    fn invoke_validation_rejects_empty_signature() {
        let state = context(3, 0, 42);
        ShrincsGolfAccount::Account::__validate__(@state, array![]);
    }
}
