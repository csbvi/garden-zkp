//! Experimental entry verification, built only with the generated test key.
//! It is intentionally incapable of authorizing any payment or other proof kind.
#[starknet::contract]
pub mod EntryVerifier {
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

    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            check_entry(self.verifier.read(), statement, proof)
        }
    }

    pub fn check_entry(
        class_hash: ClassHash, statement: Span<felt252>, proof: Span<felt252>,
    ) -> felt252 {
        assert(statement.len() == 53 && *statement.at(11) == 1, 'entry only');
        assert(
            *statement.at(34) == 0
                && *statement.at(35) == 0
                && *statement.at(33) == 0
                && *statement.at(48) == 0,
            'unsupported obligations',
        );
        let verifier = IGroth16VerifierBN254LibraryDispatcher {
            class_hash,
        };
        let actual = verifier.verify_groth16_proof_bn254(proof).unwrap();
        assert(actual.len() == 53, 'entry width');
        for i in 0_u32..53_u32 {
            let limb: u128 = (*statement.at(i)).try_into().unwrap();
            assert(*actual.at(i) == limb.into(), 'entry mismatch');
        }
        poseidon_hash_span(statement)
    }
}
