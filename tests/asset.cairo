use openzeppelin_interfaces::erc20::{
    IERC20Dispatcher, IERC20DispatcherTrait, IERC20MetadataDispatcher,
    IERC20MetadataDispatcherTrait, IERC20SafeDispatcher, IERC20SafeDispatcherTrait,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_chain_id_global,
};
use starknet::ContractAddress;

fn account(id: felt252) -> ContractAddress {
    id.try_into().unwrap()
}

fn fixture() -> IERC20Dispatcher {
    start_cheat_chain_id_global('SN_SEPOLIA');
    let class = declare("TestAsset").unwrap().contract_class();
    let (contract_address, _) = class.deploy(@array![101]).unwrap();
    IERC20Dispatcher { contract_address }
}

#[test]
fn allocation_and_precision() {
    let asset = fixture();
    let metadata = IERC20MetadataDispatcher { contract_address: asset.contract_address };
    assert_eq!(metadata.decimals(), 6);
    assert!(metadata.symbol() == "TST");
    assert_eq!(asset.total_supply(), 1_000_000_000);
    assert_eq!(asset.balance_of(account(101)), asset.total_supply());
    assert_eq!(asset.balance_of(account(102)), 0);
}

#[test]
fn rejects_other_networks_and_zero_recipient() {
    start_cheat_chain_id_global('SN_MAIN');
    let class = declare("TestAsset").unwrap().contract_class();
    assert!(class.deploy(@array![101]).is_err());
    start_cheat_chain_id_global('SN_SEPOLIA');
    assert!(class.deploy(@array![0]).is_err());
}

#[test]
#[feature("safe_dispatcher")]
fn delegate_cannot_exceed_or_reuse_an_allowance() {
    let a = account(101);
    let b = account(102);
    let delegate = account(103);
    let asset = fixture();
    let checked = IERC20SafeDispatcher { contract_address: asset.contract_address };
    start_cheat_caller_address(asset.contract_address, a);
    assert!(asset.approve(delegate, 7));
    start_cheat_caller_address(asset.contract_address, delegate);
    assert!(checked.transfer_from(a, b, 8).is_err());
    assert_eq!(asset.allowance(a, delegate), 7);
    assert!(asset.transfer_from(a, b, 7));
    assert!(checked.transfer_from(a, b, 1).is_err());
    assert_eq!(asset.allowance(a, delegate), 0);
    assert_eq!(asset.balance_of(b), 7);
    assert_eq!(asset.balance_of(a) + asset.balance_of(b), asset.total_supply());
}

#[test]
#[feature("safe_dispatcher")]
fn minimum_unit_and_failed_transfers() {
    let asset = fixture();
    let checked = IERC20SafeDispatcher { contract_address: asset.contract_address };
    start_cheat_caller_address(asset.contract_address, account(101));
    assert!(asset.transfer(account(102), 1));
    assert!(checked.transfer(account(0), 1).is_err());
    start_cheat_caller_address(asset.contract_address, account(102));
    assert!(checked.transfer(account(101), 2).is_err());
    assert_eq!(asset.balance_of(account(102)), 1);
    assert!(asset.transfer(account(101), 1));
    assert_eq!(asset.balance_of(account(101)), 1_000_000_000);
}
