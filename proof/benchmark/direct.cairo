use core::poseidon::poseidon_hash_span;
use local_entry::groth16_verifier::{
    IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
};
use local_entry::protocol::{
    DAY, IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IVaultDispatcher,
    IVaultDispatcherTrait,
};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global,
};

pub fn inputs() -> (Span<felt252>, Span<felt252>) {
    let words = read_txt(@FileTrait::new("tests/expected0.txt"));
    let proof = read_txt(@FileTrait::new("tests/proof0.txt"));
    assert(words.len() == 53, 'wrong limb count');
    (words.span(), proof.span())
}

#[test]
fn single_library_call() {
    let _ecip = declare("UniversalECIP").unwrap();
    let class_hash = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    let (s, proof) = inputs();
    let actual = IGroth16VerifierBN254LibraryDispatcher { class_hash }
        .verify_groth16_proof_bn254(proof)
        .unwrap();
    assert(actual.len() == 53, 'wrong width');
    for i in 0_u32..53_u32 {
        let limb: u128 = (*s.at(i)).try_into().unwrap();
        assert(*actual.at(i) == limb.into(), 'wrong entry');
    }
}

#[test]
fn single_direct_seal() {
    start_cheat_block_timestamp_global(2 * DAY);
    start_cheat_chain_id_global('SN_SEPOLIA');
    let _ecip = declare("UniversalECIP").unwrap();
    let logic = declare("Groth16VerifierBN254").unwrap().contract_class();
    let adapter = declare("EntryVerifier").unwrap().contract_class();
    let (verifier, _) = adapter.deploy(@array![(*logic.class_hash).into()]).unwrap();
    let (s, proof) = inputs();
    let (contract_address, _, _, receipt, result) = super::settlement::prepare_entry(
        verifier, *adapter.class_hash, s,
    );
    let v = IVaultDispatcher { contract_address };
    let view = IGardenReadV1Dispatcher { contract_address };
    let _before = read_txt(@FileTrait::new("begin.txt"));
    v.seal(result, proof);
    let _after = read_txt(@FileTrait::new("end.txt"));
    assert(view.receipt_status(receipt) == 2, 'receipt');
    assert(v.custody().ledger == 355000, 'ledger');
    let digest = poseidon_hash_span(
        array!['CHECKPOINT', *super::settlement::anchor().at(0), poseidon_hash_span(s)].span(),
    );
    assert(view.checkpoint(3).digest == digest, 'checkpoint');
}
