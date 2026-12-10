use starknet::SyscallResultTrait;
use starknet::syscalls::{call_contract_syscall, deploy_syscall};
use super::Counter;

#[test]
fn counter_starts_empty_and_emits_the_updated_value() {
    let (address, _) = deploy_syscall(Counter::TEST_CLASS_HASH, 0, [].span(), false)
        .unwrap_syscall();
    assert_eq!(
        call_contract_syscall(address, selector!("get"), [].span()).unwrap_syscall(), [0].span(),
    );
    assert_eq!(
        call_contract_syscall(address, selector!("increment"), [17].span()).unwrap_syscall(),
        [17].span(),
    );
    let (keys, data) = starknet::testing::pop_log_raw(address).unwrap();
    assert_eq!(keys, [selector!("Incremented")].span());
    assert_eq!(data, [17, 17].span());
    assert_eq!(
        call_contract_syscall(address, selector!("get"), [].span()).unwrap_syscall(), [17].span(),
    );
}

#[test]
fn revert_entrypoint_reports_a_panic() {
    let (address, _) = deploy_syscall(Counter::TEST_CLASS_HASH, 0, [].span(), false)
        .unwrap_syscall();
    let result = call_contract_syscall(address, selector!("increment_and_revert"), [9].span());
    assert!(result.is_err(), "expected counter revert");
}
