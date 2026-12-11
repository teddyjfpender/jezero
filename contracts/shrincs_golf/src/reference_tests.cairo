use starknet::testing::{
    set_account_contract_address, set_caller_address, set_contract_address, set_signature,
    set_transaction_hash, set_version,
};
use crate::account::ShrincsGolfAccount;
use crate::vectors::{
    MESSAGE, MESSAGE_SHALLOW_LAYER1, MESSAGE_SHALLOW_LAYER3, PUBLIC_KEY, PUBLIC_KEY_SHALLOW_LAYER1,
    PUBLIC_KEY_SHALLOW_LAYER3, SIGNATURE, SIGNATURE_SHALLOW_LAYER1, SIGNATURE_SHALLOW_LAYER3,
};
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

#[test]
#[available_gas(5000000000)]
fn verify_a_shallow_layer_one_signature() {
    let signature = SIGNATURE_SHALLOW_LAYER1;
    assert!(verify(MESSAGE_SHALLOW_LAYER1.into(), PUBLIC_KEY_SHALLOW_LAYER1, signature.span()));
}

#[test]
#[available_gas(5000000000)]
fn verify_a_shallow_top_layer_signature() {
    let signature = SIGNATURE_SHALLOW_LAYER3;
    assert!(verify(MESSAGE_SHALLOW_LAYER3.into(), PUBLIC_KEY_SHALLOW_LAYER3, signature.span()));
}

#[test]
#[available_gas(5000000000)]
fn reject_the_reference_signature_for_another_key() {
    let signature = SIGNATURE;
    assert!(!verify(MESSAGE.into(), PUBLIC_KEY + 1, signature.span()));
}

#[test]
#[available_gas(5000000000)]
fn reject_an_altered_reference_signature() {
    let signature = SIGNATURE;
    let mut original = signature.span();
    let mut altered = array![*original.pop_front().unwrap() + 1];
    for word in original {
        altered.append(*word);
    }
    assert!(!verify(MESSAGE.into(), PUBLIC_KEY, altered.span()));
}
