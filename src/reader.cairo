//! A consumer with no custody or callback authority.
#[starknet::contract]
pub mod CheckpointReader {
    use openzeppelin_interfaces::introspection::{ISRC5Dispatcher, ISRC5DispatcherTrait};
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::get_class_hash_at_syscall;
    use starknet::{SyscallResultTrait, get_tx_info};
    use super::super::protocol::{
        IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IReader, Target, read_id,
    };
    #[storage]
    struct Storage {
        source: Target,
        rules: u256,
        last: u64,
        history: Map<u64, felt252>,
    }
    #[constructor]
    fn constructor(ref self: ContractState, source: Target, rules: u256) {
        self.source.write(source);
        self.rules.write(rules);
    }
    #[abi(embed_v0)]
    impl Read of IReader<ContractState> {
        fn observed(self: @ContractState, sequence: u64) -> felt252 {
            self.history.read(sequence)
        }
        fn consume(ref self: ContractState, sequence: u64) -> felt252 {
            let source = self.source.read();
            let contract_address = source.address;
            assert(
                get_class_hash_at_syscall(contract_address).unwrap_syscall() == source.class_hash,
                'vault class',
            );
            assert(ISRC5Dispatcher { contract_address }.supports_interface(read_id()), 'interface');
            let v = IGardenReadV1Dispatcher { contract_address };
            let p = v.profile();
            assert(
                p.chain == get_tx_info().unbox().chain_id && p.vault == contract_address,
                'instance',
            );
            assert(
                p.rules_hash == self.rules.read() && p.schema == 1 && p.proof_profile == 1,
                'policy',
            );
            let last = self.last.read();
            assert(sequence == last + 1 && v.status().active_sequence >= sequence, 'inactive');
            let cp = v.checkpoint(sequence);
            assert(cp.digest != 0 && cp.previous_digest == self.history.read(last), 'predecessor');
            self.history.write(sequence, cp.digest);
            self.last.write(sequence);
            cp.digest
        }
    }
}
