//! Real proof dispatch for one entry on a synthetic predecessor. No verifier mocks.
use core::poseidon::poseidon_hash_span;
use local_entry::protocol::{
    DAY, IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IReaderDispatcher,
    IReaderDispatcherTrait, IReaderSafeDispatcher, IReaderSafeDispatcherTrait, IVaultDispatcher,
    IVaultDispatcherTrait, IVaultSafeDispatcher, IVaultSafeDispatcherTrait, Outcome,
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

fn wide(words: Span<felt252>, i: u32) -> u256 {
    u256 { low: (*words.at(i)).try_into().unwrap(), high: (*words.at(i + 1)).try_into().unwrap() }
}

fn attest(v: IVaultDispatcher, result: Outcome) {
    let id = poseidon_hash_span(v.close_statement(result, false));
    for replica in 201_u32..203_u32 {
        start_cheat_caller_address(v.contract_address, address(replica.into()));
        v.attest(id);
    }
    stop_cheat_caller_address(v.contract_address);
}

#[test]
#[feature("safe_dispatcher")]
fn verified_entry_reaches_custody() {
    let words = read_txt(@FileTrait::new("tests/expected0.txt"));
    let s = words.span();
    assert(s.len() == 53, 'bad entry width');
    let proof = read_txt(@FileTrait::new("tests/proof0.txt"));
    let other = read_txt(@FileTrait::new("tests/proof1.txt"));

    start_cheat_block_timestamp_global(2 * DAY);
    start_cheat_chain_id_global('SN_SEPOLIA');
    let _ecip = declare("UniversalECIP").unwrap();
    let logic = declare("Groth16VerifierBN254").unwrap().contract_class();
    let adapter = declare("EntryVerifier").unwrap().contract_class();
    let (verifier, _) = adapter.deploy(@array![(*logic.class_hash).into()]).unwrap();
    let token_class = declare("TestAsset").unwrap().contract_class();
    let (asset, _) = token_class.deploy_at(@array![101], address(2)).unwrap();
    let vault_class = declare("GardenVault").unwrap().contract_class();
    let mut config = array![
        asset.into(), (*token_class.class_hash).into(), verifier.into(),
        (*adapter.class_hash).into(), *s.at(8), *s.at(9), *s.at(38), *s.at(39), 101, 102, 103, 104,
        201, 202, 203,
    ];
    config.append_span(s.slice(18, 6));
    let (contract_address, _) = vault_class.deploy_at(@config, address(1)).unwrap();
    let reader_class = declare("CheckpointReader").unwrap().contract_class();
    let (consumer, _) = reader_class
        .deploy(
            @array![contract_address.into(), (*vault_class.class_hash).into(), *s.at(8), *s.at(9)],
        )
        .unwrap();
    let v = IVaultDispatcher { contract_address };
    let safe = IVaultSafeDispatcher { contract_address };
    let view = IGardenReadV1Dispatcher { contract_address };
    let reader = IReaderDispatcher { contract_address: consumer };
    let early = IReaderSafeDispatcher { contract_address: consumer };
    let token = IERC20Dispatcher { contract_address: asset };

    // Start at the reader's synthetic anchor. Only predecessor history and
    // opening counters are seeded. The asset balance comes from a transfer.
    store(contract_address, selector!("latest"), array![2].span());
    store(contract_address, selector!("ledger"), array![255000].span());
    store(contract_address, selector!("deposit_start"), array![1].span());
    store(contract_address, selector!("deposit_end"), array![1].span());
    let prior = map_entry_address(selector!("history"), array![2].span());
    store(contract_address, prior, array![72, *s.at(15), *s.at(16)].span());
    store(consumer, selector!("last"), array![2].span());
    store(consumer, prior, array![72].span());
    start_cheat_caller_address(asset, address(101));
    assert(token.transfer(contract_address, 255000), 'seed transfer');
    assert(token.approve(contract_address, 100000), 'allowance');
    stop_cheat_caller_address(asset);
    start_cheat_caller_address(contract_address, address(101));
    let receipt = v.deposit(8, 100000, 9);
    start_cheat_block_timestamp_global(2 * DAY + 75600);
    start_cheat_caller_address(contract_address, address(103));
    v.lock_inputs(wide(s, 24));
    start_cheat_block_timestamp_global(2 * DAY + 80000);
    let result = Outcome {
        next_root: wide(s, 41),
        next_ledger_total: 355000,
        disposition_root: wide(s, 44),
        ticket_root: wide(s, 46),
        tickets_issued: 0,
        recovery_root: wide(s, 49),
        archive_digest: wide(s, 51),
    };
    let statement = v.close_statement(result, false);
    assert(statement == s, 'vault and signer disagree');
    attest(v, result);
    // A valid proof under the very same key, for a different signed order.
    assert(safe.seal(result, other.span()).is_err(), 'swapped proof');
    let mut changed = result;
    changed.archive_digest = changed.archive_digest ^ 1;
    attest(v, changed);
    assert(safe.seal(changed, proof.span()).is_err(), 'swapped bulletin');
    assert(view.status().latest_sequence == 2, 'advanced on failure');
    assert(v.custody().deposits == 100000 && v.custody().ledger == 255000, 'custody changed');
    assert(view.receipt_status(receipt) == 1, 'early import');
    v.seal(result, proof.span());
    assert(view.receipt_status(receipt) == 2, 'missing import');
    assert(safe.seal(result, proof.span()).is_err(), 'seal replay');
    assert(v.custody().deposits == 0 && v.custody().ledger == 355000, 'wrong ledger');
    assert(token.balance_of(contract_address) == 355000, 'wrong custody');
    assert(early.consume(3).is_err(), 'early checkpoint');
    start_cheat_block_timestamp_global(3 * DAY);
    let expected = poseidon_hash_span(array!['CHECKPOINT', 72, poseidon_hash_span(s)].span());
    assert(reader.consume(3) == expected, 'wrong checkpoint');
    assert(early.consume(3).is_err(), 'repeated checkpoint');
}
