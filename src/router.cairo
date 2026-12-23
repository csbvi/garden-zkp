//! Maps each proof kind to one Garaga verifier class. Nothing can change after deployment.
use starknet::ClassHash;

#[starknet::interface]
pub trait IRouter<T> {
    /// Return true only if a verified proof of this kind has exactly this public input.
    fn verify(self: @T, kind: u8, statement: u256, proof: Span<felt252>) -> bool;
    fn verifier(self: @T, kind: u8) -> ClassHash;
}
/// The entry point of every generated Garaga Groth16 verifier.
#[starknet::interface]
pub trait IGroth16VerifierBN254<T> {
    fn verify_groth16_proof_bn254(
        self: @T, full_proof_with_hints: Span<felt252>,
    ) -> Result<Span<u256>, felt252>;
}
#[starknet::contract]
pub mod ProofRouter {
    use core::num::traits::Zero;
    use starknet::ClassHash;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use super::{
        IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher, IRouter,
    };

    #[storage]
    struct Storage {
        verifiers: Map<u8, ClassHash>,
    }
    /// One class each for close, collect, exit, challenge, keys and award.
    #[constructor]
    fn constructor(ref self: ContractState, circuits: Span<ClassHash>) {
        assert(circuits.len() == 6, 'circuits');
        for class in circuits {
            assert(class.is_non_zero(), 'empty circuit');
        }
        for kind in 1_u8..9_u8 {
            self.verifiers.write(kind, *circuits.at(circuit(kind)));
        }
    }
    /// Kinds 1 and 2 share the close circuit. Kinds 7 and 8 share the award circuit.
    fn circuit(kind: u8) -> u32 {
        let kind: u32 = kind.into();
        if kind == 1 {
            0
        } else if kind < 8 {
            kind - 2
        } else {
            5
        }
    }
    #[abi(embed_v0)]
    impl Router of IRouter<ContractState> {
        fn verify(self: @ContractState, kind: u8, statement: u256, proof: Span<felt252>) -> bool {
            let class_hash = self.verifiers.read(kind);
            assert(class_hash.is_non_zero(), 'kind');
            let public = IGroth16VerifierBN254LibraryDispatcher { class_hash }
                .verify_groth16_proof_bn254(proof)
                .expect('proof');
            public.len() == 1 && *public.at(0) == statement
        }
        fn verifier(self: @ContractState, kind: u8) -> ClassHash {
            self.verifiers.read(kind)
        }
    }
}
