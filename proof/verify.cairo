// Compiled only in the one-use Garaga test package.
use local_entry::groth16_verifier::{
    IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{DeclareResultTrait, declare};

fn expected_inputs(words: Span<felt252>) -> Array<u256> {
    assert(words.len() == 112, 'wrong input width');
    let mut inputs = array![];
    for i in 0_u32..56_u32 {
        let low: u128 = (*words.at(i * 2)).try_into().unwrap();
        let high: u128 = (*words.at(i * 2 + 1)).try_into().unwrap();
        if i < 53 {
            assert(high == 0, 'oversized close limb');
        }
        inputs.append(u256 { low, high });
    }
    inputs
}

fn matches(actual: Span<u256>, expected: Span<u256>) -> bool {
    if actual.len() != 56 || expected.len() != 56 {
        return false;
    }
    for i in 0_u32..56_u32 {
        if *actual.at(i) != *expected.at(i) {
            return false;
        }
    }
    true
}

fn check_inputs(actual: Span<u256>, expected: Span<u256>) {
    assert(matches(actual, expected), 'wrong entry');
    for changed in 0_u32..56_u32 {
        let mut wrong = array![];
        for i in 0_u32..56_u32 {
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
