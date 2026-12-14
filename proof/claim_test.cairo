//! Verify a late score after processor loss with an actual day-three funding receipt.
use core::poseidon::poseidon_hash_span;
use local_entry::protocol::{
    DAY, IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IVaultDispatcher,
    IVaultDispatcherTrait, IVaultSafeDispatcher, IVaultSafeDispatcherTrait, IVerifierSafeDispatcher,
    IVerifierSafeDispatcherTrait, Payment,
};
use openzeppelin_interfaces::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::ContractAddress;

fn address(x: felt252) -> ContractAddress {
    x.try_into().unwrap()
}

fn attest(v: IVaultDispatcher, words: Span<felt252>) {
    for i in 201_u32..203_u32 {
        start_cheat_caller_address(v.contract_address, address(i.into()));
        v.attest(poseidon_hash_span(words));
    }
    stop_cheat_caller_address(v.contract_address);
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
    let words = read_txt(@FileTrait::new("tests/expected2.txt"));
    let s = words.span();
    let proof = read_txt(@FileTrait::new("tests/proof2.txt"));
    let first = read_txt(@FileTrait::new("tests/expected0.txt"));
    let last = read_txt(@FileTrait::new("tests/expected1.txt"));
    let a = request(first.span());
    let b = request(last.span());
    let proof_a = read_txt(@FileTrait::new("tests/proof0.txt"));
    let proof_b = read_txt(@FileTrait::new("tests/proof1.txt"));
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(2 * DAY);
    let _ecip = declare("UniversalECIP").unwrap();
    let logic = declare("Groth16VerifierBN254").unwrap().contract_class();
    let award = declare("AwardGroth16VerifierBN254").unwrap().contract_class();
    let entry = declare("EntryGroth16VerifierBN254").unwrap().contract_class();
    let entry_adapter = declare("EntryVerifier").unwrap().contract_class();
    let (checked_entry, _) = entry_adapter.deploy(@array![(*entry.class_hash).into()]).unwrap();
    let adapter = declare("ClaimVerifier").unwrap().contract_class();
    let (verifier, _) = adapter
        .deploy(
            @array![checked_entry.into(), (*award.class_hash).into(), (*logic.class_hash).into()],
        )
        .unwrap();
    let close = read_txt(@FileTrait::new("tests/expected3.txt"));
    let paid_entry = read_txt(@FileTrait::new("tests/proof3.txt"));
    let other = read_txt(@FileTrait::new("tests/proof4.txt"));
    let (contract_address, asset) = super::settlement::seal_entry(
        verifier, *adapter.class_hash, close.span(), paid_entry.span(), other.span(),
    );
    let v = IVaultDispatcher { contract_address };
    let safe = IVaultSafeDispatcher { contract_address };
    let read = IGardenReadV1Dispatcher { contract_address };
    let token = IERC20Dispatcher { contract_address: asset };
    start_cheat_caller_address(asset, address(101));
    assert(token.approve(contract_address, 100000000), 'allowance');
    stop_cheat_caller_address(asset);
    start_cheat_caller_address(contract_address, address(101));
    let receipt = v.fund_day(7, 3, 100000000);
    start_cheat_block_timestamp_global(7 * DAY);
    v.freeze();
    start_cheat_caller_address(contract_address, address(102));
    v.post_decision(3, *s.at(25));
    stop_cheat_caller_address(contract_address);
    let root = u256 { low: (*s.at(28)).try_into().unwrap(), high: (*s.at(29)).try_into().unwrap() };
    let archive = u256 {
        low: (*s.at(30)).try_into().unwrap(), high: (*s.at(31)).try_into().unwrap(),
    };
    let statement = v.terminal_statement(3, 0, root, archive);
    assert(statement == s, 'terminal statement');
    let verify = IVerifierSafeDispatcher { contract_address: verifier };
    let mut changed_entry = array![*proof.at(0) + 1];
    changed_entry.append_span(proof.span().slice(1, proof.len() - 1));
    assert(
        *verify.verify(s, changed_entry.span()).unwrap_err().at(0) == 'award checkpoint',
        'wrong opening',
    );
    // Even a correctly recomputed checkpoint for the other valid entry
    // must not open this proof's earning snapshot.
    let other_entry = read_txt(@FileTrait::new("tests/expected4.txt"));
    let other_anchor = poseidon_hash_span(
        array!['CHECKPOINT', *proof.at(0), poseidon_hash_span(other_entry.span())].span(),
    );
    let mut alternate = array![*proof.at(0)];
    alternate.append_span(other_entry.span());
    alternate.append_span(proof.span().slice(54, proof.len() - 54));
    let mut forked = array![];
    forked.append_span(s.slice(0, 12));
    forked.append(other_anchor);
    forked.append_span(s.slice(13, 19));
    assert(
        *verify.verify(forked.span(), alternate.span()).unwrap_err().at(0) == 'award opening',
        'unrelated entry',
    );
    let mut late = array![];
    late.append_span(s.slice(0, 26));
    late.append(*s.at(26) + 1);
    late.append_span(s.slice(27, 5));
    assert(
        *verify.verify(late.span(), proof.span()).unwrap_err().at(0) == 'award inputs',
        'wrong deadline',
    );
    assert(
        *safe.complete_frozen(3, 0, root, archive, proof.span()).unwrap_err().at(0) == 'replicas',
        'missing replicas',
    );
    let changed = archive ^ 1;
    attest(v, v.terminal_statement(3, 0, root, changed));
    assert(safe.complete_frozen(3, 0, root, changed, proof.span()).is_err(), 'wrong archive');
    attest(v, v.terminal_statement(3, 0, root ^ 1, archive));
    assert(safe.complete_frozen(3, 0, root ^ 1, archive, proof.span()).is_err(), 'wrong awards');
    assert(read.receipt_status(receipt) == 1, 'premature import');
    assert(v.custody().funding == 100000000 && v.custody().ledger == 355000, 'reserve changed');
    attest(v, statement);
    v.complete_frozen(3, 0, root, archive, proof.span());
    assert(read.receipt_status(receipt) == 2, 'missing terminal import');
    assert(safe.complete_frozen(3, 0, root, archive, proof.span()).is_err(), 'duplicate award');
    assert(v.custody().funding == 0 && v.custody().ledger == 100355000, 'award conservation');
    assert(token.balance_of(contract_address) == 100355000, 'unexpected transfer');
    start_cheat_block_timestamp_global(126 * DAY - 1);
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
    let mut unrelated = array![0, *proof_a.at(1) + 1];
    unrelated.append_span(proof_a.span().slice(2, proof_a.len() - 2));
    assert(safe.spend_frozen(a, unrelated.span()).is_err(), 'unrelated award');
    let mut fork = array![];
    fork.append_span(proof_a.span().slice(0, 14));
    fork.append(*proof_a.at(14) + 1);
    fork.append_span(proof_a.span().slice(15, proof_a.len() - 15));
    assert(
        *verify.verify(first.span(), fork.span()).unwrap_err().at(0) == 'award history',
        'unrelated history',
    );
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
    assert(v.custody().ledger == 100339976, 'premature debit');
    v.spend_frozen(b, proof_b.span());
    assert(*safe.spend_frozen(b, proof_b.span()).unwrap_err().at(0) == 'spent', 'repeated final');
    assert(
        v.custody().ledger == 100305000 && token.balance_of(contract_address) == 100305000,
        'remaining liability',
    );
    assert(
        token.balance_of(address(71)) == 50000 && token.balance_of(address(72)) == 0,
        'wrong payout',
    );
}
