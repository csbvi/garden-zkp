// Compiled only in the package that Garaga generates for one circuit.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{DeclareResultTrait, declare};
use starknet::SyscallResultTrait;
use starknet::syscalls::library_call_syscall;

#[test]
fn accepts_only_this_statement() {
    let _ecip = declare("UniversalECIP").unwrap();
    let class = *declare("Groth16VerifierBN254").unwrap().contract_class().class_hash;
    // The file holds the words of the span, without the length before them.
    let mut proof = array![];
    read_txt(@FileTrait::new("tests/proof_calldata.txt")).span().serialize(ref proof);
    let statement = read_txt(@FileTrait::new("tests/statement.txt"));
    let (low, high) = (*statement.at(0), *statement.at(1));
    let entry = selector!("verify_groth16_proof_bn254");

    let mut result = library_call_syscall(class, entry, proof.span()).unwrap_syscall();
    let inputs: Result<Span<u256>, felt252> = Serde::deserialize(ref result).unwrap();
    let inputs = inputs.unwrap();
    assert(inputs.len() == 1, 'one public input');
    let seen = *inputs.at(0);
    assert(seen.low.into() == low && seen.high.into() == high, 'another statement');

    // The same proof with a changed statement.
    let mut changed = array![];
    let mut found = 0_u32;
    for i in 0..proof.len() {
        let word = *proof.at(i);
        if word == low && i + 1 < proof.len() && *proof.at(i + 1) == high {
            changed.append(word + 1);
            found += 1;
        } else {
            changed.append(word);
        }
    }
    assert(found == 1, 'statement not in calldata');
    if let Result::Ok(mut answer) = library_call_syscall(class, entry, changed.span()) {
        let inputs: Result<Span<u256>, felt252> = Serde::deserialize(ref answer).unwrap();
        assert(inputs.is_err(), 'changed statement accepted');
    }
}
