//! Disposable measurements only.
use super::groth16_verifier::{
    IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
};
#[starknet::interface]
pub trait IOne<T> {
    fn one(self: @T, x: u256, y: u256) -> u256;
}
#[starknet::interface]
pub trait IMany<T> {
    fn once(self: @T, x: u256, y: u256) -> u256;
    fn twenty(self: @T, x: u256, y: u256) -> u256;
    fn absorb(self: @T, words: Span<u256>) -> u256;
}
#[starknet::contract]
pub mod HashNone {
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl One of super::IOne<ContractState> {
        fn one(self: @ContractState, x: u256, y: u256) -> u256 {
            if x == y {
                x
            } else {
                y
            }
        }
    }
}
#[starknet::contract]
pub mod HashOne {
    use garaga::hashes::poseidon_bn254::poseidon_hash_2;
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl One of super::IOne<ContractState> {
        fn one(self: @ContractState, x: u256, y: u256) -> u256 {
            poseidon_hash_2(x, y)
        }
    }
}
#[starknet::contract]
pub mod HashMany {
    use garaga::hashes::poseidon_bn254::poseidon_hash_2;
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl Many of super::IMany<ContractState> {
        fn once(self: @ContractState, x: u256, y: u256) -> u256 {
            poseidon_hash_2(x, y)
        }
        fn twenty(self: @ContractState, x: u256, y: u256) -> u256 {
            let mut state = x;
            for _ in 0_u32..20_u32 {
                state = poseidon_hash_2(state, y);
            }
            state
        }
        fn absorb(self: @ContractState, words: Span<u256>) -> u256 {
            let mut state = 0;
            for word in words {
                state = poseidon_hash_2(state, *word);
            }
            state
        }
    }
}
#[starknet::interface]
pub trait IRelation<T> {
    fn check(
        self: @T, key: starknet::ClassHash, statement: Span<felt252>, proof: Span<felt252>,
    ) -> felt252;
}
pub fn check_key(
    class_hash: starknet::ClassHash, statement: Span<felt252>, proof: Span<felt252>,
) -> felt252 {
    let actual = IGroth16VerifierBN254LibraryDispatcher { class_hash }
        .verify_groth16_proof_bn254(proof)
        .unwrap();
    assert(actual.len() == statement.len(), 'width');
    for i in 0_u32..statement.len() {
        let limb: u128 = (*statement.at(i)).try_into().unwrap();
        assert(*actual.at(i) == limb.into(), 'mismatch');
    }
    core::poseidon::poseidon_hash_span(statement)
}
#[starknet::contract]
pub mod RelationCheck {
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl Check of super::IRelation<ContractState> {
        fn check(
            self: @ContractState,
            key: starknet::ClassHash,
            statement: Span<felt252>,
            proof: Span<felt252>,
        ) -> felt252 {
            super::check_key(key, statement, proof)
        }
    }
}
#[starknet::contract]
pub mod Router {
    use core::num::traits::Zero;
    use starknet::ClassHash;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use super::super::protocol::IVerifier;
    #[storage]
    struct Storage {
        keys: Map<felt252, ClassHash>,
    }
    #[constructor]
    fn constructor(ref self: ContractState, keys: Span<ClassHash>) {
        assert(keys.len() == 8, 'eight keys');
        let mut kind = 1;
        for key in keys {
            assert((*key).is_non_zero(), 'empty key');
            self.keys.write(kind, *key);
            kind += 1;
        }
    }
    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            let key = self.keys.read(*statement.at(11));
            assert(key.is_non_zero(), 'unknown proof');
            super::check_key(key, statement, proof)
        }
    }
}
#[starknet::contract]
pub mod HopRouter {
    use core::num::traits::Zero;
    use starknet::ClassHash;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use super::super::protocol::IVerifier;
    use super::{IRelationDispatcherTrait, IRelationLibraryDispatcher};
    #[storage]
    struct Storage {
        keys: Map<felt252, ClassHash>,
        relations: Map<felt252, ClassHash>,
    }
    #[constructor]
    fn constructor(ref self: ContractState, keys: Span<ClassHash>, relation: ClassHash) {
        assert(keys.len() == 8, 'eight keys');
        let mut kind = 1;
        for key in keys {
            assert((*key).is_non_zero(), 'empty key');
            self.keys.write(kind, *key);
            self.relations.write(kind, relation);
            kind += 1;
        }
    }
    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            let kind = *statement.at(11);
            let key = self.keys.read(kind);
            let class_hash = self.relations.read(kind);
            assert(key.is_non_zero() && class_hash.is_non_zero(), 'unknown proof');
            IRelationLibraryDispatcher { class_hash }.check(key, statement, proof)
        }
    }
}
