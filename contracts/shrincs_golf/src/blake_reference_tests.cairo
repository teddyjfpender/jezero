use starknet::testing::{
    set_account_contract_address, set_caller_address, set_contract_address, set_signature,
    set_transaction_hash, set_version,
};
use crate::account::ShrincsGolfAccount;
use crate::blake_vectors::{
    MESSAGE, MESSAGE_EIGHT, MESSAGE_FIVE, MESSAGE_ONE, PUBLIC_KEY, PUBLIC_KEY_EIGHT,
    PUBLIC_KEY_FIVE, PUBLIC_KEY_ONE, SIGNATURE, SIGNATURE_EIGHT, SIGNATURE_FIVE, SIGNATURE_ONE,
};
use crate::vectors::{MESSAGE as SHA_MESSAGE, PUBLIC_KEY as SHA_KEY, SIGNATURE as SHA_SIGNATURE};
use crate::verifier::verify;

#[test]
#[available_gas(100000000)]
fn validate_blake2s_invoke_with_the_reference_signature() {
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
#[available_gas(100000000)]
fn verify_blake2s_message_one() {
    let signature = SIGNATURE_ONE;
    assert!(verify(MESSAGE_ONE.into(), PUBLIC_KEY_ONE, signature.span()));
}

#[test]
#[available_gas(100000000)]
fn verify_blake2s_message_five() {
    let signature = SIGNATURE_FIVE;
    assert!(verify(MESSAGE_FIVE.into(), PUBLIC_KEY_FIVE, signature.span()));
}

#[test]
#[available_gas(100000000)]
fn verify_blake2s_message_eight() {
    let signature = SIGNATURE_EIGHT;
    assert!(verify(MESSAGE_EIGHT.into(), PUBLIC_KEY_EIGHT, signature.span()));
}

#[test]
#[available_gas(100000000)]
fn reject_blake2s_signature_with_altered_message() {
    let signature = SIGNATURE;
    let message: u256 = MESSAGE.into();
    let altered = u256 { low: message.low, high: message.high ^ 0x1000000000000000000000000000000 };
    assert!(!verify(altered, PUBLIC_KEY, signature.span()));
}

#[test]
#[available_gas(100000000)]
fn reject_blake2s_signature_with_altered_key() {
    let signature = SIGNATURE;
    let altered = PUBLIC_KEY ^ 0x1000000000000000000000000000000;
    assert!(!verify(MESSAGE.into(), altered, signature.span()));
}

#[test]
#[available_gas(100000000)]
fn reject_blake2s_signature_with_altered_bytes() {
    let signature = SIGNATURE;
    let mut original = signature.span();
    let first: u256 = (*original.pop_front().unwrap()).into();
    let changed = u256 { low: first.low, high: first.high ^ 0x10000000000000000000000000000 };
    let mut altered = array![changed.try_into().unwrap()];
    for word in original {
        altered.append(*word);
    }
    assert!(!verify(MESSAGE.into(), PUBLIC_KEY, altered.span()));
}

#[test]
#[available_gas(100000000)]
fn reject_sha256_signature_on_the_blake2s_verifier() {
    let signature = SHA_SIGNATURE;
    assert!(!verify(SHA_MESSAGE.into(), SHA_KEY, signature.span()));
}
