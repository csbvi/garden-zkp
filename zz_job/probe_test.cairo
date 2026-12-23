use local_entry::groth16_verifier::{
    IGroth16VerifierBN254Dispatcher, IGroth16VerifierBN254DispatcherTrait,
};
use local_entry::probe::{IManyDispatcher, IManyDispatcherTrait};
use local_entry::protocol::{DAY, IVaultDispatcher, IVaultDispatcherTrait};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global,
};
use super::direct::inputs;

fn hashes() -> IManyDispatcher {
    let (contract_address, _) = declare("HashMany")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    IManyDispatcher { contract_address }
}
fn wide(words: Span<felt252>, i: u32) -> u256 {
    u256 { low: (*words.at(i)).try_into().unwrap(), high: (*words.at(i + 1)).try_into().unwrap() }
}
#[test]
fn poseidon_vectors() {
    let words = read_txt(@FileTrait::new("tests/poseidon.txt"));
    let s = words.span();
    let h = hashes();
    assert(s.len() == 24, 'four vectors');
    for n in 0_u32..4_u32 {
        let i = 6 * n;
        assert(h.once(wide(s, i), wide(s, i + 2)) == wide(s, i + 4), 'circomlib mismatch');
    }
}
#[test]
fn poseidon_alias() {
    let p = 21888242871839275222246405745257275088548364400416034343698204186575808495617_u256;
    let h = hashes();
    assert(h.once(1 + p, 2) == h.once(1, 2), 'no alias');
}
#[test]
fn hash_once() {
    hashes().once(0x123456789abcdef0123456789abcdef0123456789abcdef, 7);
}
#[test]
fn hash_twenty() {
    hashes().twenty(0x123456789abcdef0123456789abcdef0123456789abcdef, 7);
}
#[test]
fn hash_absorb() {
    let mut words: Array<u256> = array![];
    for i in 0_u32..40_u32 {
        words.append(0x123456789abcdef0123456789abcdef0123456789abcdef + i.into());
    }
    hashes().absorb(words.span());
}
fn verify(name: ByteArray, path: ByteArray, count: u32) {
    let _ecip = declare("UniversalECIP").unwrap();
    let (contract_address, _) = declare(name).unwrap().contract_class().deploy(@array![]).unwrap();
    let proof = read_txt(@FileTrait::new(path));
    let v = IGroth16VerifierBN254Dispatcher { contract_address };
    assert(v.verify_groth16_proof_bn254(proof.span()).unwrap().len() == count, 'width');
}
#[test]
fn verify_n1() {
    verify("N1Groth16VerifierBN254", "tests/proofn1.txt", 1);
}
#[test]
fn verify_n2() {
    verify("N2Groth16VerifierBN254", "tests/proofn2.txt", 2);
}
#[test]
fn verify_n40() {
    verify("N40Groth16VerifierBN254", "tests/proofn40.txt", 40);
}
#[test]
fn verify_n53() {
    verify("N53Groth16VerifierBN254", "tests/proofn53.txt", 53);
}
fn routed(name: ByteArray, hop: bool) {
    start_cheat_block_timestamp_global(2 * DAY);
    start_cheat_chain_id_global('SN_SEPOLIA');
    let _ecip = declare("UniversalECIP").unwrap();
    let key = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    let relation = *declare("RelationCheck").unwrap().contract_class().class_hash;
    let router = declare(name).unwrap().contract_class();
    let mut config = array![8];
    for _ in 0_u32..8_u32 {
        config.append(key.into());
    }
    if hop {
        config.append(relation.into());
    }
    let (verifier, _) = router.deploy(@config).unwrap();
    let (s, proof) = inputs();
    let (contract_address, _, _, _, result) = super::settlement::prepare_entry(
        verifier, *router.class_hash, s,
    );
    let v = IVaultDispatcher { contract_address };
    v.seal(result, proof);
    assert(v.custody().ledger == 355000, 'ledger');
}
#[test]
fn routed_seal() {
    routed("Router", false);
}
#[test]
fn hopped_seal() {
    routed("HopRouter", true);
}
