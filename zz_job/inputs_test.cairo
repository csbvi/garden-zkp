use local_entry::groth16_verifier::{
    IGroth16VerifierBN254Dispatcher, IGroth16VerifierBN254DispatcherTrait,
};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};

fn verify(name: ByteArray, path: ByteArray, count: u32) {
    let _ecip = declare("UniversalECIP").unwrap();
    let (contract_address, _) = declare(name).unwrap().contract_class().deploy(@array![]).unwrap();
    let proof = read_txt(@FileTrait::new(path));
    let v = IGroth16VerifierBN254Dispatcher { contract_address };
    assert(v.verify_groth16_proof_bn254(proof.span()).unwrap().len() == count, 'width');
}
#[test]
fn inputs_68_full() {
    verify("N68Groth16VerifierBN254", "tests/proofn68_0.txt", 68);
}
#[test]
fn inputs_68_quiet() {
    verify("N68Groth16VerifierBN254", "tests/proofn68_1.txt", 68);
}
#[test]
fn inputs_109_full() {
    verify("N109Groth16VerifierBN254", "tests/proofn109_0.txt", 109);
}
#[test]
fn inputs_109_quiet() {
    verify("N109Groth16VerifierBN254", "tests/proofn109_1.txt", 109);
}
