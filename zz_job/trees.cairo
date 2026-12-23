//! Disposable cost model of the v1 vault's hashing. Constant first links are assumed cached.
use garaga::hashes::poseidon_bn254::poseidon_hash_2;

#[starknet::interface]
pub trait IModel<T> {
    fn chain(self: @T, words: Span<u256>) -> u256;
    fn pack(self: @T, small: Span<u64>) -> Span<u256>;
    fn append(ref self: T, batch: u256) -> u256;
    fn set_key(ref self: T, index: u32, fields: Span<u256>) -> u256;
    fn publish(ref self: T, entries: Span<u64>) -> u256;
    fn publish_packed(ref self: T, entries: Span<u64>) -> u256;
}
pub fn chain(start: u256, words: Span<u256>) -> u256 {
    let mut state = start;
    for word in words {
        state = poseidon_hash_2(state, *word);
    }
    state
}
/// Cost model only: three 64-bit values and one below 2^56 per word, so each word is below 2^248.
pub fn pack(mut small: Span<u64>) -> Array<u256> {
    let mut out = array![];
    while !small.is_empty() {
        let a: u128 = next(ref small).into();
        let b: u128 = next(ref small).into();
        let c: u128 = next(ref small).into();
        let d: u128 = next(ref small).into();
        assert(d < 0x100000000000000, 'wide');
        out.append(u256 { low: a + b * 0x10000000000000000, high: c + d * 0x10000000000000000 });
    }
    out
}
fn next(ref words: Span<u64>) -> u64 {
    match words.pop_front() {
        Some(word) => *word,
        None => 0,
    }
}
#[starknet::contract]
pub mod Model {
    use garaga::hashes::poseidon_bn254::poseidon_hash_2;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    #[storage]
    struct Storage {
        zeros: Map<u32, u256>,
        frontier: Map<u32, u256>,
        count: u64,
        root: u256,
        known: Map<u256, bool>,
        nodes: Map<(u32, u32), u256>,
        key_root: u256,
        entries: Map<(u32, u32), u64>,
        catalog: u256,
    }
    #[constructor]
    fn constructor(ref self: ContractState) {
        let mut zero = 0;
        for level in 0_u32..32_u32 {
            self.zeros.write(level, zero);
            zero = poseidon_hash_2(zero, zero);
        }
        // Two earlier leaves, so that the measured append uses an existing frontier.
        self.count.write(3);
        self.frontier.write(0, 5);
        self.frontier.write(1, 6);
    }
    #[abi(embed_v0)]
    impl ModelImpl of super::IModel<ContractState> {
        fn chain(self: @ContractState, words: Span<u256>) -> u256 {
            super::chain(1, words)
        }
        fn pack(self: @ContractState, small: Span<u64>) -> Span<u256> {
            super::pack(small).span()
        }
        fn append(ref self: ContractState, batch: u256) -> u256 {
            let count = self.count.read();
            let mut index = count;
            let mut node = poseidon_hash_2(2, batch);
            let mut stored = false;
            for level in 0_u32..32_u32 {
                node =
                    if index % 2 == 0 {
                        if !stored {
                            self.frontier.write(level, node);
                            stored = true;
                        }
                        poseidon_hash_2(node, self.zeros.read(level))
                    } else {
                        poseidon_hash_2(self.frontier.read(level), node)
                    };
                index = index / 2;
            }
            self.count.write(count + 1);
            self.root.write(node);
            self.known.write(node, true);
            node
        }
        fn set_key(ref self: ContractState, index: u32, fields: Span<u256>) -> u256 {
            assert(fields.len() == 8 && index < 128, 'key');
            let mut node = super::chain(3, fields);
            let mut position = index;
            for level in 0_u32..7_u32 {
                self.nodes.write((level, position), node);
                node =
                    if position % 2 == 0 {
                        poseidon_hash_2(node, self.nodes.read((level, position + 1)))
                    } else {
                        poseidon_hash_2(self.nodes.read((level, position - 1)), node)
                    };
                position = position / 2;
            }
            self.key_root.write(node);
            node
        }
        fn publish(ref self: ContractState, entries: Span<u64>) -> u256 {
            assert(entries.len() == 72, 'entries');
            let mut root = 4;
            for node in 0_u32..8_u32 {
                let mut leaf: u256 = 5;
                for field in 0_u32..9_u32 {
                    let value = *entries.at(node * 9 + field);
                    self.entries.write((node, field), value);
                    leaf = poseidon_hash_2(leaf, value.into());
                }
                root = poseidon_hash_2(root, leaf);
            }
            self.catalog.write(root);
            root
        }
        fn publish_packed(ref self: ContractState, entries: Span<u64>) -> u256 {
            assert(entries.len() == 72, 'entries');
            let mut root = 4;
            for node in 0_u32..8_u32 {
                let mut word: u256 = 0;
                for field in 0_u32..9_u32 {
                    let value = *entries.at(node * 9 + field);
                    assert(value < 0x4000000, 'field');
                    word = word * 0x4000000 + value.into();
                }
                self.entries.write((node, 0), 1);
                root = poseidon_hash_2(root, poseidon_hash_2(5, word));
            }
            self.catalog.write(root);
            root
        }
    }
}
