//! Test-only verification of a day-three award followed by two payments.
#[starknet::contract]
pub mod ClaimVerifier {
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ClassHash, ContractAddress};
    use super::super::groth16_verifier::{
        IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
    };
    use super::super::protocol::{IVerifier, IVerifierDispatcher, IVerifierDispatcherTrait};

    #[storage]
    struct Storage {
        entry: ContractAddress,
        award: ClassHash,
        claim: ClassHash,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState, entry: ContractAddress, award: ClassHash, claim: ClassHash,
    ) {
        self.entry.write(entry);
        self.award.write(award);
        self.claim.write(claim);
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

    fn verify_note(statement: Span<felt252>, masked: felt252, note: u256) {
        assert(statement.len() == 32 && *statement.at(11) == 7, 'terminal award only');
        assert(*statement.at(17) == 3 && *statement.at(24) == 3, 'wrong award day');

        let mut output = array!['AWARD_OUTPUTS', *statement.at(25), masked];
        note.serialize(ref output);
        output.append_span(statement.slice(30, 2));
        let value: u256 = poseidon_hash_span(output.span()).into();
        assert(
            value.low.into() == *statement.at(28) && value.high.into() == *statement.at(29),
            'award output',
        );
    }

    fn verify_award(key: ClassHash, statement: Span<felt252>, proof: Span<felt252>) {
        let verifier = IGroth16VerifierBN254LibraryDispatcher { class_hash: key };
        // Open the checkpoint that the vault supplies. Only the authenticated
        // successor root from the sealed entry can fund this allocation.
        let entry = proof.slice(1, 53);
        let anchor = poseidon_hash_span(
            array!['CHECKPOINT', *proof.at(0), poseidon_hash_span(entry)].span(),
        );
        assert(*statement.at(12) == anchor && *entry.at(13) == 2, 'award checkpoint');
        let values = verifier
            .verify_groth16_proof_bn254(proof.slice(54, proof.len() - 54))
            .unwrap();
        assert(values.len() == 15, 'award width');
        assert(*values.at(9) == root(entry, 41), 'award opening');
        assert(*values.at(12) == (*statement.at(27)).into(), 'wrong award funding');

        // The issuer pins the input commitment and context, independently
        // of the prover's seven masked outputs. Keep both scalar limbs.
        let mut decision = array!['AWARD_INPUTS'];
        decision.append_span(statement.slice(0, 25));
        decision.append(*statement.at(26));
        for i in 8_u32..15_u32 {
            (*values.at(i)).serialize(ref decision);
        }
        assert(poseidon_hash_span(decision.span()) == *statement.at(25), 'award inputs');

        let mut masked = array!['MASKED'];
        for i in 0_u32..7_u32 {
            (*values.at(i)).serialize(ref masked);
        }
        verify_note(statement, poseidon_hash_span(masked.span()), *values.at(7));
    }

    fn verify_claim(key: ClassHash, statement: Span<felt252>, proof: Span<felt252>) {
        let offset = if *proof.at(0) == 0 {
            34
        } else {
            2
        };
        let prior = *proof.at(0);
        let verifier = IGroth16VerifierBN254LibraryDispatcher { class_hash: key };
        let values = verifier
            .verify_groth16_proof_bn254(proof.slice(offset, proof.len() - offset))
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

        if prior == 0 {
            // The vault stored this statement digest at completion. Open its
            // exact third grant before allowing it to fund any withdrawal.
            let award = proof.slice(2, 32);
            let expected = poseidon_hash_span(array!['AWARD', 0, poseidon_hash_span(award)].span());
            assert(notes == expected, 'award history');
            verify_note(award, *proof.at(1), note);
        } else {
            let expected = poseidon_hash_span(
                array!['CHANGE', *proof.at(1), note.low.into(), note.high.into(), prior].span(),
            );
            assert(notes == expected && change == 0, 'grant successor');
        }
    }

    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            if statement.len() == 53 && *statement.at(11) == 1 {
                let verifier = IVerifierDispatcher { contract_address: self.entry.read() };
                return verifier.verify(statement, proof);
            }
            if statement.len() == 32 && *statement.at(11) == 7 {
                verify_award(self.award.read(), statement, proof);
            } else {
                assert(statement.len() == 26 && *statement.at(11) == 4, 'frozen grant only');
                verify_claim(self.claim.read(), statement, proof);
            }
            poseidon_hash_span(statement)
        }
    }
}
