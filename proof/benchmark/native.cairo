//! Local experiment only. No deployment or alternative verification mode in the vault.
use starknet::{ClassHash, ContractAddress};

#[starknet::interface]
pub trait IVirtualEntry<T> {
    fn publish(self: @T, statement: Span<felt252>, proof: Span<felt252>);
}

// A synthetic L1 destination. The actual L2 vault address is inside the signed vector.
pub const DESTINATION: felt252 = 0x1234;
pub const PROGRAM: felt252 = 0x1c7be3225dfb33359b3ba9ffbe1542b7da27879b6d89f47b967e512463fd324;

#[starknet::contract]
pub mod VirtualEntry {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::send_message_to_l1_syscall;
    use starknet::{SyscallResultTrait, get_caller_address, get_tx_info};
    use super::super::adapter::EntryVerifier::check_entry;
    use super::{ClassHash, ContractAddress, DESTINATION, IVirtualEntry};

    #[storage]
    struct Storage {
        verifier: ClassHash,
        sender: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, verifier: ClassHash, sender: ContractAddress) {
        self.verifier.write(verifier);
        self.sender.write(sender);
    }

    #[abi(embed_v0)]
    impl Publish of IVirtualEntry<ContractState> {
        fn publish(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) {
            let sender = get_caller_address();
            assert(sender == self.sender.read(), 'virtual sender');
            assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'virtual chain');
            // The class embeds this run's Groth16 VK. Never take a key hash from calldata.
            let verifier = self.verifier.read();
            let digest = check_entry(verifier, statement, proof);
            let payload = array!['ENTRY_V1', sender.into(), verifier.into(), digest];
            send_message_to_l1_syscall(DESTINATION, payload.span()).unwrap_syscall();
        }
    }
}

#[starknet::contract]
pub mod FactVerifier {
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::{
        get_block_hash_syscall, get_class_hash_at_syscall, get_execution_info_v3_syscall,
    };
    use starknet::{SyscallResultTrait, get_caller_address};
    use super::super::protocol::IVerifier;
    use super::{ClassHash, ContractAddress, DESTINATION, PROGRAM};

    #[storage]
    struct Storage {
        vault: ContractAddress,
        source: ContractAddress,
        source_class: ClassHash,
        sender: ContractAddress,
        verifier: ClassHash,
        reference: u64,
        config: felt252,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        vault: ContractAddress,
        source: ContractAddress,
        source_class: ClassHash,
        sender: ContractAddress,
        verifier: ClassHash,
        reference: u64,
        config: felt252,
    ) {
        self.vault.write(vault);
        self.source.write(source);
        self.source_class.write(source_class);
        self.sender.write(sender);
        self.verifier.write(verifier);
        self.reference.write(reference);
        self.config.write(config);
    }

    #[abi(embed_v0)]
    impl Verify of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            let vault = self.vault.read();
            assert(get_caller_address() == vault, 'vault only');
            assert(proof == array!['FACT_V1'].span(), 'unexpected calldata');
            let info = get_execution_info_v3_syscall().unwrap_syscall().unbox();
            let tx = info.tx_info.unbox();
            assert(tx.chain_id == 'SN_SEPOLIA', 'wrong chain');
            assert(statement.len() == 53 && *statement.at(11) == 1, 'entry only');
            let mut domain = array![];
            let chain: u256 = tx.chain_id.into();
            chain.serialize(ref domain);
            let address: felt252 = vault.into();
            let wide: u256 = address.into();
            wide.serialize(ref domain);
            assert(statement.slice(2, 4) == domain.span(), 'domain');
            let f = tx.proof_facts;
            assert(f.len() == 9, 'one fact');
            assert(*f.at(0) == 'PROOF2' && *f.at(1) == 'VIRTUAL_SNOS', 'proof type');
            assert(*f.at(2) == PROGRAM && *f.at(3) == 'VIRTUAL_SNOS0', 'program');
            let reference = self.reference.read();
            assert(*f.at(4) == reference.into() && *f.at(6) == self.config.read(), 'context');
            let block_hash = get_block_hash_syscall(reference).unwrap_syscall();
            assert(block_hash != 0 && *f.at(5) == block_hash, 'block');
            let source = self.source.read();
            assert(
                get_class_hash_at_syscall(source).unwrap_syscall() == self.source_class.read(),
                'source class',
            );
            // The calling vault built the statement from current storage and checked the
            // clock. It imports the receipt and advances the sequence in the same call.
            let digest = poseidon_hash_span(statement);
            let hash = poseidon_hash_span(
                array![
                    source.into(), DESTINATION, 4, 'ENTRY_V1', self.sender.read().into(),
                    self.verifier.read().into(), digest,
                ]
                    .span(),
            );
            assert(*f.at(7) == 1 && *f.at(8) == hash, 'message');
            digest
        }
    }
}
