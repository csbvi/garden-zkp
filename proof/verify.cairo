// Compiled only in the one-use Garaga test package.
use local_entry::groth16_verifier::{
    IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
};
use local_entry::protocol::DAY;
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global,
};

fn expected_inputs(words: Span<felt252>) -> Array<u256> {
    assert(words.len() == 53, 'wrong input width');
    let mut inputs = array![];
    for word in words {
        let low: u128 = (*word).try_into().unwrap();
        inputs.append(u256 { low, high: 0 });
    }
    inputs
}

fn matches(actual: Span<u256>, expected: Span<u256>) -> bool {
    if actual.len() != 53 || expected.len() != 53 {
        return false;
    }
    for i in 0_u32..53_u32 {
        if *actual.at(i) != *expected.at(i) {
            return false;
        }
    }
    true
}

fn check_inputs(actual: Span<u256>, expected: Span<u256>) {
    assert(matches(actual, expected), 'wrong entry');
    for changed in 0_u32..53_u32 {
        let mut wrong = array![];
        for i in 0_u32..53_u32 {
            let word = *expected.at(i);
            wrong.append(if changed == i {
                word + 1
            } else {
                word
            });
        }
        assert(!matches(actual, wrong.span()), 'accepted changed entry');
    }
}

#[test]
fn check_joint_close() {
    let _ecip = declare("UniversalECIP").unwrap();
    let class_hash = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    let verifier = IGroth16VerifierBN254LibraryDispatcher { class_hash };
    let a = read_txt(@FileTrait::new("tests/proof0.txt"));
    let b = read_txt(@FileTrait::new("tests/proof1.txt"));
    let first = verifier.verify_groth16_proof_bn254(a.span()).unwrap();
    let second = verifier.verify_groth16_proof_bn254(b.span()).unwrap();
    let x = expected_inputs(read_txt(@FileTrait::new("tests/expected0.txt")).span());
    let y = expected_inputs(read_txt(@FileTrait::new("tests/expected1.txt")).span());
    check_inputs(first, x.span());
    check_inputs(second, y.span());
    assert(!matches(first, y.span()), 'second entry accepted');
    assert(!matches(second, x.span()), 'first entry accepted');
}

#[test]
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
    super::settlement::seal_entry(verifier, *adapter.class_hash, s, proof.span(), other.span());
}
