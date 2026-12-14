//! Fixed to a single frozen grant and one change note in the test package.
#[starknet::contract]
pub mod ClaimVerifier {
    use core::poseidon::poseidon_hash_span;
    use starknet::ClassHash;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::super::groth16_verifier::{
        IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
    };
    use super::super::protocol::IVerifier;

    #[storage]
    struct Storage {
        verifier: ClassHash,
    }

    #[constructor]
    fn constructor(ref self: ContractState, verifier: ClassHash) {
        self.verifier.write(verifier);
    }

    fn root(words: Span<felt252>, i: u32) -> u256 {
        let value = u256 {
            low: (*words.at(i)).try_into().unwrap(), high: (*words.at(i + 1)).try_into().unwrap(),
        };
        assert(
            value < 21888242871839275222246405745257275088548364400416034343698204186575808495617,
            'noncanonical root',
        );
        value
    }

    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            assert(statement.len() == 26 && *statement.at(11) == 4, 'frozen grant only');
            let prior = *proof.at(0);
            let verifier = IGroth16VerifierBN254LibraryDispatcher {
                class_hash: self.verifier.read(),
            };
            let values = verifier
                .verify_groth16_proof_bn254(proof.slice(1, proof.len() - 1))
                .unwrap();
            assert(values.len() == 28, 'claim width');
            for i in 0_u32..26_u32 {
                assert(*values.at(i + 2) == (*statement.at(i)).into(), 'wrong claim');
            }
            let note = *values.at(0);
            assert(note != 0 && *values.at(1) != 0, 'empty authorization');
            assert(root(statement, 15) != 0, 'empty authority');
            let change = root(statement, 21);
            let notes = *statement.at(14);
            if notes == 0 {
                assert(prior == 0 && note == root(statement, 12), 'grant opening');
            } else {
                let expected = poseidon_hash_span(
                    array!['CHANGE', 0, note.low.into(), note.high.into(), prior].span(),
                );
                assert(prior != 0 && notes == expected && change == 0, 'grant successor');
            }
            poseidon_hash_span(statement)
        }
    }
}
