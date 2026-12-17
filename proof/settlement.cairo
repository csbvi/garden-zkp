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
    start_cheat_block_timestamp_global, start_cheat_caller_address, stop_cheat_caller_address,
    store,
};
use starknet::{ClassHash, ContractAddress};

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

// The driver records this checkpoint before intake, independently of the proof.
pub fn anchor() -> Span<felt252> {
    let a = read_txt(@FileTrait::new("tests/prior.txt"));
    assert(a.len() == 4 && *a.at(3) == 255000, 'prior shape');
    let expected = poseidon_hash_span(
        array!['OPENING', 'SN_SEPOLIA', 1, 2, 2, 1, 0, *a.at(1), *a.at(2), *a.at(3)].span(),
    );
    assert(*a.at(0) == expected, 'wrong anchor');
    a.span()
}

pub fn prepare_entry(
    verifier: ContractAddress, adapter_hash: ClassHash, s: Span<felt252>,
) -> (ContractAddress, ContractAddress, ContractAddress, felt252, Outcome) {
    assert(s.len() == 53, 'bad entry width');
    let token_class = declare("TestAsset").unwrap().contract_class();
    let (asset, _) = token_class.deploy_at(@array![101], address(2)).unwrap();
    let vault_class = declare("GardenVault").unwrap().contract_class();
    let mut config = array![
        asset.into(), (*token_class.class_hash).into(), verifier.into(), adapter_hash.into(),
        *s.at(8), *s.at(9), *s.at(38), *s.at(39), 101, 102, 103, 104, 201, 202, 203,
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
    let token = IERC20Dispatcher { contract_address: asset };

    // Start at the reader's synthetic anchor. Only predecessor history and
    // opening counters are seeded. The asset balance comes from a transfer.
    let a = anchor();
    store(contract_address, selector!("latest"), array![2].span());
    store(contract_address, selector!("ledger"), a.slice(3, 1));
    store(contract_address, selector!("deposit_start"), array![1].span());
    store(contract_address, selector!("deposit_end"), array![1].span());
    let prior = map_entry_address(selector!("history"), array![2].span());
    store(contract_address, prior, a.slice(0, 3));
    store(consumer, selector!("last"), array![2].span());
    store(consumer, prior, a.slice(0, 1));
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
    (contract_address, asset, consumer, receipt, result)
}

#[feature("safe_dispatcher")]
pub fn seal_entry(
    verifier: ContractAddress,
    adapter_hash: ClassHash,
    s: Span<felt252>,
    proof: Span<felt252>,
    other: Span<felt252>,
) -> (ContractAddress, ContractAddress) {
    let (contract_address, asset, consumer, receipt, result) = prepare_entry(
        verifier, adapter_hash, s,
    );
    let v = IVaultDispatcher { contract_address };
    let safe = IVaultSafeDispatcher { contract_address };
    let view = IGardenReadV1Dispatcher { contract_address };
    let reader = IReaderDispatcher { contract_address: consumer };
    let early = IReaderSafeDispatcher { contract_address: consumer };
    let token = IERC20Dispatcher { contract_address: asset };
    // Change the actual prior state, then attest even this wrong statement.
    let slot = map_entry_address(selector!("history"), array![2].span());
    let a = anchor();
    store(contract_address, slot, array![*a.at(0), *a.at(1) + 1, *a.at(2)].span());
    attest(v, result);
    assert(safe.seal(result, proof).is_err(), 'wrong predecessor');
    assert(view.receipt_status(receipt) == 1, 'stale import');
    store(contract_address, slot, a.slice(0, 3));
    // A commitment to the statement cannot stand in for the Groth16 proof.
    assert(safe.seal(result, array![poseidon_hash_span(s)].span()).is_err(), 'digest only');
    assert(v.close_statement(result, false) == s, 'changed statement');
    // A valid proof under the very same key, for a different signed order.
    assert(safe.seal(result, other).is_err(), 'swapped proof');
    let mut changed = result;
    changed.archive_digest = changed.archive_digest ^ 1;
    attest(v, changed);
    assert(safe.seal(changed, proof).is_err(), 'swapped bulletin');
    assert(view.status().latest_sequence == 2, 'advanced on failure');
    assert(v.custody().deposits == 100000 && v.custody().ledger == 255000, 'custody changed');
    assert(view.receipt_status(receipt) == 1, 'early import');
    v.seal(result, proof);
    assert(view.receipt_status(receipt) == 2, 'missing import');
    assert(safe.seal(result, proof).is_err(), 'seal replay');
    assert(v.custody().deposits == 0 && v.custody().ledger == 355000, 'wrong ledger');
    assert(token.balance_of(contract_address) == 355000, 'wrong custody');
    assert(early.consume(3).is_err(), 'early checkpoint');
    start_cheat_block_timestamp_global(3 * DAY);
    let expected = poseidon_hash_span(
        array!['CHECKPOINT', *anchor().at(0), poseidon_hash_span(s)].span(),
    );
    assert(reader.consume(3) == expected, 'wrong checkpoint');
    assert(early.consume(3).is_err(), 'repeated checkpoint');
    (contract_address, asset)
}
