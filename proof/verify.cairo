// Compiled only in the one-use Garaga test package.
use local_entry::groth16_verifier::{
    IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{DeclareResultTrait, declare};

fn matches(actual: Span<u256>, expected: Span<felt252>) -> bool {
    if actual.len() != 53 || expected.len() != 53 {
        return false;
    }
    for i in 0_u32..53_u32 {
        if *actual.at(i) != (*expected.at(i)).into() {
            return false;
        }
    }
    true
}

#[test]
fn check_joint_close() {
    let _ecip = declare("UniversalECIP").unwrap();
    let class_hash = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    let verifier = IGroth16VerifierBN254LibraryDispatcher { class_hash };
    let file = FileTrait::new("tests/proof_calldata.txt");
    let calldata = read_txt(@file);
    let actual = verifier.verify_groth16_proof_bn254(calldata.span()).unwrap();
    let vector = FileTrait::new("tests/expected.txt");
    let expected = read_txt(@vector);
    assert(matches(actual, expected.span()), 'wrong entry');
    // Even a valid proof cannot be relayed for a different archived close.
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
