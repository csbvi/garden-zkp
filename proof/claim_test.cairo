//! The seeded frozen checkpoint contains exactly one grant and one holder.
use core::poseidon::poseidon_hash_span;
use local_entry::protocol::{
    DAY, IVaultDispatcher, IVaultDispatcherTrait, IVaultSafeDispatcher, IVaultSafeDispatcherTrait,
    Payment,
};
use openzeppelin_interfaces::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, map_entry_address,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    stop_cheat_caller_address, store,
};
use starknet::ContractAddress;

fn address(x: felt252) -> ContractAddress {
    x.try_into().unwrap()
}

fn request(words: Span<felt252>) -> Payment {
    let mut remaining = words.slice(17, 9);
    let payment = Serde::<Payment>::deserialize(ref remaining).unwrap();
    assert(remaining.is_empty(), 'trailing words');
    payment
}

#[test]
#[feature("safe_dispatcher")]
fn frozen_grant_paid_once() {
    let first = read_txt(@FileTrait::new("tests/expected0.txt"));
    let last = read_txt(@FileTrait::new("tests/expected1.txt"));
    let a = request(first.span());
    let b = request(last.span());
    let proof_a = read_txt(@FileTrait::new("tests/proof0.txt"));
    let proof_b = read_txt(@FileTrait::new("tests/proof1.txt"));
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(4 * DAY);
    let _ecip = declare("UniversalECIP").unwrap();
    let logic = declare("Groth16VerifierBN254").unwrap().contract_class();
    let adapter = declare("ClaimVerifier").unwrap().contract_class();
    let (verifier, _) = adapter.deploy(@array![(*logic.class_hash).into()]).unwrap();
    let token_class = declare("TestAsset").unwrap().contract_class();
    let (asset, _) = token_class.deploy_at(@array![101], address(2)).unwrap();
    let vault_class = declare("GardenVault").unwrap().contract_class();
    let config = array![
        asset.into(), (*token_class.class_hash).into(), verifier.into(),
        (*adapter.class_hash).into(), 42, 0, *first.at(15), *first.at(16), 101, 102, 103, 104, 201,
        202, 203, 31, 0, 32, 0, 33, 0,
    ];
    let (contract_address, _) = vault_class.deploy_at(@config, address(1)).unwrap();
    let v = IVaultDispatcher { contract_address };
    let safe = IVaultSafeDispatcher { contract_address };
    let token = IERC20Dispatcher { contract_address: asset };
    store(contract_address, selector!("latest"), array![1].span());
    store(contract_address, selector!("ledger"), array![50000].span());
    let checkpoint = map_entry_address(selector!("history"), array![1].span());
    store(
        contract_address,
        checkpoint,
        array![72, *first.at(12), *first.at(13), 31, 0, 14, 0, 345600].span(),
    );
    start_cheat_caller_address(asset, address(101));
    assert(token.transfer(contract_address, 50000), 'seed transfer');
    stop_cheat_caller_address(asset);
    start_cheat_block_timestamp_global(126 * DAY - 1);
    v.freeze();
    assert(
        *safe.spend_frozen(a, proof_a.span()).unwrap_err().at(0) == 'activation',
        'future withdrawal',
    );
    start_cheat_block_timestamp_global(126 * DAY);
    let digest = poseidon_hash_span(first.span());
    start_cheat_caller_address(contract_address, address(201));
    v.attest(digest);
    assert(safe.spend_frozen(a, proof_a.span()).is_err(), 'missing replica');
    start_cheat_caller_address(contract_address, address(202));
    v.attest(digest);
    stop_cheat_caller_address(contract_address);
    v.spend_frozen(a, proof_a.span());
    assert(token.balance_of(address(71)) == 15024, 'partial transfer');
    assert(safe.spend_frozen(a, proof_a.span()).is_err(), 'repeated partial');
    assert(safe.spend_frozen(b, proof_b.span()).is_err(), 'premature final');
    start_cheat_block_timestamp_global(410 * DAY);
    let mut wrong = b;
    wrong.to = address(72);
    assert(safe.spend_frozen(wrong, proof_b.span()).is_err(), 'redirected');
    let mut substituted = array![digest + 1];
    substituted.append_span(proof_b.span().slice(1, proof_b.len() - 1));
    assert(safe.spend_frozen(b, substituted.span()).is_err(), 'wrong predecessor');
    assert(v.custody().ledger == 34976, 'premature debit');
    v.spend_frozen(b, proof_b.span());
    assert(*safe.spend_frozen(b, proof_b.span()).unwrap_err().at(0) == 'spent', 'repeated final');
    assert(
        v.custody().ledger == 0 && token.balance_of(contract_address) == 0, 'remaining liability',
    );
    assert(
        token.balance_of(address(71)) == 50000 && token.balance_of(address(72)) == 0,
        'wrong payout',
    );
}
