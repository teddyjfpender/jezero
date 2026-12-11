use starknet::testing::{
    set_account_contract_address, set_caller_address, set_contract_address, set_signature,
    set_transaction_hash, set_version,
};
use crate::account::ShrincsGolfAccount;
use crate::vectors::{MESSAGE, PUBLIC_KEY, SIGNATURE};
use crate::verifier::verify;

#[test]
#[available_gas(20000000000)]
fn validate_invoke_with_the_reference_signature() {
    set_contract_address(42.try_into().unwrap());
    set_caller_address(0.try_into().unwrap());
    set_account_contract_address(42.try_into().unwrap());
    set_version(3);
    set_transaction_hash(MESSAGE);
    let signature = SIGNATURE;
    set_signature(signature.span());
    let mut state = ShrincsGolfAccount::contract_state_for_testing();
    ShrincsGolfAccount::constructor(ref state, PUBLIC_KEY);
    assert_eq!(ShrincsGolfAccount::Account::__validate__(@state, array![]), starknet::VALIDATED);
}

#[test]
#[available_gas(20000000000)]
fn reject_the_reference_signature_on_another_hash() {
    let signature = SIGNATURE;
    assert!(!verify((MESSAGE + 1).into(), PUBLIC_KEY, signature.span()));
}
