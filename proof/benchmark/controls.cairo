//! The message comes from real verification. Only the consumer's proof facts are mocked.
use core::poseidon::poseidon_hash_span;
use local_entry::native::{
    DESTINATION, IVirtualEntryDispatcher, IVirtualEntryDispatcherTrait, IVirtualEntrySafeDispatcher,
    IVirtualEntrySafeDispatcherTrait, PROGRAM,
};
use local_entry::protocol::{
    DAY, IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IReaderDispatcher,
    IReaderDispatcherTrait, IVaultDispatcher, IVaultDispatcherTrait, IVaultSafeDispatcher,
    IVaultSafeDispatcherTrait, IVerifierSafeDispatcher, IVerifierSafeDispatcherTrait, Outcome, SEAL,
};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1SpyTrait, declare, map_entry_address,
    spy_messages_to_l1, start_cheat_block_hash, start_cheat_block_number_global,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    start_cheat_proof_facts, store,
};
use starknet::{ClassHash, ContractAddress};

fn address(x: felt252) -> ContractAddress {
    x.try_into().unwrap()
}

fn prepare_source() -> (ContractAddress, ClassHash, ClassHash) {
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(2 * DAY);
    let _ecip = declare("UniversalECIP").unwrap();
    let logic = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    let wrapper = declare("VirtualEntry").unwrap().contract_class();
    let (source, _) = wrapper.deploy(@array![logic.into(), 555]).unwrap();
    (source, *wrapper.class_hash, logic)
}

fn message(source: ContractAddress, logic: ClassHash, digest: felt252) -> Span<felt252> {
    array![source.into(), DESTINATION, 4, 'ENTRY_V1', 555, logic.into(), digest].span()
}

fn replace(s: Span<felt252>, index: u32) -> Span<felt252> {
    let mut out = array![];
    out.append_span(s.slice(0, index));
    out.append(*s.at(index) + 1);
    out.append_span(s.slice(index + 1, s.len() - index - 1));
    out.span()
}

#[test]
fn single_virtual_publish() {
    let (source, _, logic) = prepare_source();
    start_cheat_caller_address(source, address(555));
    let (s, proof) = super::direct::inputs();
    let mut spy = spy_messages_to_l1();
    IVirtualEntryDispatcher { contract_address: source }.publish(s, proof);
    let mut sent = spy.get_messages().messages;
    assert(sent.len() == 1, 'message count');
    let (from, m) = sent.pop_front().unwrap();
    assert(from == source && m.to_address == DESTINATION.try_into().unwrap(), 'route');
    assert(
        m.payload.span() == message(source, logic, poseidon_hash_span(s)).slice(3, 4), 'payload',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn virtual_rejections() {
    let (source, _, _) = prepare_source();
    let wrapper = IVirtualEntrySafeDispatcher { contract_address: source };
    let (s, proof) = super::direct::inputs();
    let other = read_txt(@FileTrait::new("tests/proof1.txt"));
    let mut spy = spy_messages_to_l1();
    assert(wrapper.publish(s, proof).is_err(), 'sender accepted');
    start_cheat_caller_address(source, address(555));
    assert(wrapper.publish(s, other.span()).is_err(), 'different proof');
    assert(wrapper.publish(replace(s, 51), proof).is_err(), 'altered limb');
    assert(spy.get_messages().messages.is_empty(), 'unexpected message');
}

fn facts(hash: felt252) -> Span<felt252> {
    array!['PROOF2', 'VIRTUAL_SNOS', PROGRAM, 'VIRTUAL_SNOS0', 100, 123, 456, 1, hash].span()
}

#[feature("safe_dispatcher")]
fn reject(adapter: ContractAddress, f: Span<felt252>, result: Outcome, receipt: felt252) {
    let contract_address = address(1);
    let v = IVaultDispatcher { contract_address };
    let view = IGardenReadV1Dispatcher { contract_address };
    let before = v.close_statement(result, false);
    let safe = IVaultSafeDispatcher { contract_address };
    start_cheat_proof_facts(adapter, f);
    assert(safe.seal(result, array!['FACT_V1'].span()).is_err(), 'bad seal');
    assert(v.close_statement(result, false) == before, 'changed statement');
    assert(view.status().latest_sequence == 2 && view.receipt_status(receipt) == 1, 'advanced');
    let c = v.custody();
    assert(c.deposits == 100000 && c.ledger == 255000 && c.tickets == 0, 'changed custody');
}

#[test]
#[feature("safe_dispatcher")]
fn direct_requires_proof() {
    // Even the exact synthetic facts accepted by the parser cannot seal a direct vault.
    let (source, _, logic) = prepare_source();
    let (s, proof) = super::direct::inputs();
    let adapter = declare("EntryVerifier").unwrap().contract_class();
    let (verifier, _) = adapter.deploy(@array![logic.into()]).unwrap();
    let (contract_address, _, _, receipt, result) = super::settlement::prepare_entry(
        verifier, *adapter.class_hash, s,
    );
    let digest = poseidon_hash_span(s);
    let valid = facts(poseidon_hash_span(message(source, logic, digest)));
    start_cheat_block_number_global(120);
    start_cheat_block_hash(verifier, 100, 123);
    reject(verifier, valid, result, receipt);
    let v = IVaultDispatcher { contract_address };
    v.seal(result, proof);
    let view = IGardenReadV1Dispatcher { contract_address };
    assert(view.receipt_status(receipt) == 2, 'missing import');
    let expected = poseidon_hash_span(
        array!['CHECKPOINT', *super::settlement::anchor().at(0), digest].span(),
    );
    assert(view.checkpoint(3).digest == expected, 'wrong checkpoint');
}

#[test]
#[feature("safe_dispatcher")]
fn single_mock_seal() {
    mock_fact_consumption(false);
}

#[test]
#[feature("safe_dispatcher")]
fn mock_fact_rejections() {
    mock_fact_consumption(true);
}

#[feature("safe_dispatcher")]
fn mock_fact_consumption(controls: bool) {
    let (source, class, logic) = prepare_source();
    let (s, _) = super::direct::inputs();
    let adapter = declare("FactVerifier").unwrap().contract_class();
    let config = array![1, source.into(), class.into(), 555, logic.into(), 100, 456];
    let (verifier, _) = adapter.deploy(@config).unwrap();
    let (contract_address, _, reader, receipt, result) = super::settlement::prepare_entry(
        verifier, *adapter.class_hash, s,
    );
    let view = IGardenReadV1Dispatcher { contract_address };
    let v = IVaultDispatcher { contract_address };
    let digest = poseidon_hash_span(s);
    let preimage = message(source, logic, digest);
    let hash = poseidon_hash_span(preimage);
    let valid = facts(hash);
    start_cheat_block_number_global(120);
    start_cheat_block_hash(verifier, 100, 123);
    let marker = array!['FACT_V1'].span();
    if controls {
        reject(verifier, array![].span(), result, receipt);
        for i in 0_u32..9_u32 {
            reject(verifier, replace(valid, i), result, receipt);
        }
        // Recompute the message hash after changing each of source, destination, length,
        // tag, sender, generated verifier (including VK) and statement digest.
        for i in 0_u32..7_u32 {
            reject(verifier, facts(poseidon_hash_span(replace(preimage, i))), result, receipt);
        }
        let mut extra = array![];
        extra.append_span(replace(valid, 7));
        extra.append(hash);
        reject(verifier, extra.span(), result, receipt);
        start_cheat_proof_facts(verifier, valid);
        let outside = IVerifierSafeDispatcher { contract_address: verifier };
        assert(outside.verify(s, marker).is_err(), 'outside caller');
        start_cheat_chain_id_global('WRONG_CHAIN');
        reject(verifier, valid, result, receipt);
        start_cheat_chain_id_global('SN_SEPOLIA');
        let prior = map_entry_address(selector!("history"), array![2].span());
        store(contract_address, prior, array![*super::settlement::anchor().at(0), 17, 18].span());
        reject(verifier, valid, result, receipt);
        store(contract_address, prior, super::settlement::anchor().slice(0, 3));
        start_cheat_block_timestamp_global(2 * DAY + SEAL);
        reject(verifier, valid, result, receipt);
        start_cheat_block_timestamp_global(2 * DAY + 80000);
        // Fail *after* the adapter has returned a matching digest.
        let quorum = map_entry_address(selector!("availability"), array![digest].span());
        store(contract_address, quorum, array![1].span());
        reject(verifier, valid, result, receipt);
        store(contract_address, quorum, array![3].span());
    }
    start_cheat_proof_facts(verifier, valid);
    v.seal(result, marker);
    let expected = poseidon_hash_span(
        array!['CHECKPOINT', *super::settlement::anchor().at(0), digest].span(),
    );
    assert(view.checkpoint(3).digest == expected && view.receipt_status(receipt) == 2, 'seal');
    if controls {
        let safe = IVaultSafeDispatcher { contract_address };
        assert(safe.seal(result, marker).is_err(), 'replay');
        assert(view.status().latest_sequence == 3, 'replayed');
        assert(view.checkpoint(3).digest == expected, 'replaced');
    }
    assert(v.custody().ledger == 355000 && v.custody().deposits == 0, 'custody');
    start_cheat_block_timestamp_global(3 * DAY);
    assert(IReaderDispatcher { contract_address: reader }.consume(3) == expected, 'reader');
}
