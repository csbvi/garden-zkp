//! Node Pools with public totals and private owners. A measurement, never to hold value.
pub mod node;
pub mod words;
use node::{Node, Saved};

pub const NOTES: u8 = 0;
pub const RECORDS: u8 = 1;

/// One of the two trees. Leaves wait in a line until someone proves a batch of them.
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Tree {
    pub waiting: u64, // number of the next leaf in the line
    pub taken: u64, // leaves already in the tree
    pub batches: u64,
    pub root: u256,
}

#[starknet::interface]
pub trait IPools<T> {
    /// Issuer: opens a node, and publishes a week's awards and the list of Zones.
    fn add(ref self: T, node: u32, zone: u8);
    fn issue(ref self: T, epoch: u32, awards: felt252, budget: u64, zones: u256);
    /// Anyone: brings a node one week forward.
    fn roll(ref self: T, node: u32, award: u64, zone: u8, path: Span<felt252>);
    /// Anyone: moves leaves from the line into a tree. The words are those the line was made of.
    fn append(ref self: T, tree: u8, root: u256, words: Span<u256>, proof: Span<felt252>);
    /// A public payment into a cash note, or straight into a node. `inner` hides the owner.
    fn deposit(ref self: T, amount: u64, inner: u256, memo: Span<felt252>);
    fn open(ref self: T, node: u32, amount: u64, inner: u256, memo: Span<felt252>);
    /// A member moves cash notes into a node. `notes` are the change and the stake.
    fn stake(
        ref self: T,
        node: u32,
        amount: u64,
        root: u256,
        markers: [u256; 2],
        notes: [u256; 2],
        memo: Span<felt252>,
        proof: Span<felt252>,
    );
    /// A member takes unlocked G out. `notes` are the rest of the position and a cash note, which
    /// is used when the destination is 0.
    fn claim(
        ref self: T,
        node: u32,
        amount: u64,
        roots: [u256; 2],
        marker: u256,
        notes: [u256; 2],
        destination: felt252,
        memo: Span<felt252>,
        proof: Span<felt252>,
    );
    /// A member carries a position to an older week, after more changes of Zone than one claim can
    /// follow. `at` is the number of that week's record in the line.
    fn refresh(
        ref self: T,
        record: [u256; 5],
        at: u64,
        roots: [u256; 2],
        marker: u256,
        notes: [u256; 2],
        memo: Span<felt252>,
        proof: Span<felt252>,
    );
    fn context(self: @T) -> felt252;
    fn node(self: @T, node: u32) -> (Node, Saved);
    fn tree(self: @T, tree: u8) -> Tree;
}

#[starknet::contract]
pub mod Pools {
    use core::num::traits::Zero;
    use core::poseidon::{hades_permutation, poseidon_hash_span};
    use openzeppelin_interfaces::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
    use sepolia_asset::hashing::{MODULUS, node as pair};
    use sepolia_asset::router::{
        IGroth16VerifierBN254DispatcherTrait, IGroth16VerifierBN254LibraryDispatcher,
    };
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{
        ClassHash, ContractAddress, get_block_timestamp, get_caller_address, get_contract_address,
        get_tx_info,
    };
    use super::node::{Node, Packing, Saved, SavedImpl, SavedPacking, UNIT, week};
    use super::words::evaluate;
    use super::{NOTES, RECORDS, Tree};

    /// Proof kinds 0 and 1 append to the tree with the same number.
    const STAKE: u8 = 2;
    const CLAIM: u8 = 3;

    #[storage]
    struct Storage {
        token: ContractAddress,
        issuer: ContractAddress,
        start: u64,
        length: u64,
        context: felt252,
        verifiers: Map<u8, ClassHash>,
        owed: u64,
        awards: Map<u32, felt252>,
        budgets: Map<u32, u64>,
        zones: u256,
        nodes: Map<u32, Node>,
        saved: Map<u32, Saved>,
        trees: Map<u8, Tree>,
        lines: Map<(u8, u64), felt252>, // hash of everything up to a number in the line
        roots: Map<(u8, u256), bool>,
        spent: Map<u256, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Record: Record,
        Note: Note,
        Moved: Moved,
        Appended: Appended,
    }
    /// The fifth word of a node's record. The other four follow from the public totals.
    #[derive(Drop, starknet::Event)]
    struct Record {
        #[key]
        node: u32,
        saved: Saved,
        last: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct Note {
        leaf: u256,
        memo: Span<felt252>,
    }
    /// A member finds their own action by its marker and derives the new note from the secret.
    #[derive(Drop, starknet::Event)]
    struct Moved {
        #[key]
        marker: u256,
        node: u32,
        epoch: u32,
        amount: u64,
    }
    #[derive(Drop, starknet::Event)]
    struct Appended {
        #[key]
        tree: u8,
        batch: u64,
        taken: u64,
        root: u256,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        token: ContractAddress,
        issuer: ContractAddress,
        start: u64,
        length: u64,
        empty: u256,
        verifiers: [ClassHash; 4],
    ) {
        self.token.write(token);
        self.issuer.write(issuer);
        self.start.write(start);
        self.length.write(length);
        let chain = get_tx_info().unbox().chain_id;
        let here = get_contract_address().into();
        self.context.write(poseidon_hash_span(array!['POOLS', chain, here].span()));
        let mut kind = 0_u8;
        for class in verifiers.span() {
            assert(class.is_non_zero(), 'verifier');
            self.verifiers.write(kind, *class);
            kind += 1;
        }
        for tree in array![NOTES, RECORDS] {
            self.trees.write(tree, Tree { waiting: 0, taken: 0, batches: 0, root: empty });
        }
    }

    #[abi(embed_v0)]
    impl Contract of super::IPools<ContractState> {
        fn add(ref self: ContractState, node: u32, zone: u8) {
            assert(get_caller_address() == self.issuer.read(), 'issuer');
            assert(node != 0 && zone < 4 && self.saved.read(node).node == 0, 'node');
            let empty = Node { zone, g: 0, held: 0, waiting: 0, fees: 0, lp: 0, own: 0, locked: 0 };
            self.nodes.write(node, empty);
            let runs = (0, 0, 0, 0);
            let epoch = self.now();
            let first = Saved { node, epoch, g: 0, price_g: 1, lp: 0, price_lp: UNIT, runs };
            self.saved.write(node, first);
        }

        fn issue(ref self: ContractState, epoch: u32, awards: felt252, budget: u64, zones: u256) {
            assert(get_caller_address() == self.issuer.read(), 'issuer');
            assert(epoch == self.now() && self.awards.read(epoch) == 0 && awards != 0, 'epoch');
            self.awards.write(epoch, awards);
            self.budgets.write(epoch, budget);
            self.zones.write(zones);
            self.owed.write(self.owed.read() + budget);
            self.covered();
        }

        fn roll(ref self: ContractState, node: u32, award: u64, zone: u8, path: Span<felt252>) {
            let last = self.saved.read(node);
            let mut state = self.nodes.read(node);
            let epoch = last.epoch + 1;
            assert(last.node != 0 && epoch <= self.now(), 'early');
            let root = self.awards.read(epoch);
            if root == 0 {
                // An issuer that misses a whole week cannot stop the clock of the members.
                assert(epoch < self.now() && award == 0 && zone == state.zone, 'awards');
            } else {
                assert(zone < 4, 'zone');
                let row = array![node.into(), epoch.into(), award.into(), zone.into()];
                let mut side = node;
                let mut hash = poseidon_hash_span(row.span());
                for other in path {
                    let (left, right) = if side % 2 == 0 {
                        (hash, *other)
                    } else {
                        (*other, hash)
                    };
                    let (next, _, _) = hades_permutation(left, right, 2);
                    hash = next;
                    side /= 2;
                }
                assert(hash == root && side == 0, 'row');
                self.budgets.write(epoch, self.budgets.read(epoch) - award);
            }
            let (saved, fifth) = week(ref state, last, award, zone);
            self.nodes.write(node, state);
            self.saved.write(node, saved);
            let mut words = saved.words();
            words.append(fifth);
            self.wait(RECORDS, words.span());
            self.emit(Record { node, saved, last: fifth });
        }

        fn append(
            ref self: ContractState, tree: u8, root: u256, words: Span<u256>, proof: Span<felt252>,
        ) {
            let mut state = self.trees.read(tree);
            let (width, size) = if tree == NOTES {
                (1, 256)
            } else {
                (5, 32)
            };
            let count = words.len() / width;
            assert(count > 0 && count <= size && words.len() == count * width, 'batch');
            let end = state.taken + count.into();
            let hash = follow(self.lines.read((tree, state.taken)), words);
            assert(end <= state.waiting && hash == self.lines.read((tree, end)), 'line');
            let mut list = array![state.root, root, state.batches.into()];
            list.append_span(words);
            self.check(tree, list.span(), proof);
            let batch = state.batches;
            state = Tree { waiting: state.waiting, taken: end, batches: batch + 1, root };
            self.trees.write(tree, state);
            self.roots.write((tree, root), true);
            self.emit(Appended { tree, batch, taken: end, root });
        }

        fn deposit(ref self: ContractState, amount: u64, inner: u256, memo: Span<felt252>) {
            self.receive(amount);
            self.note(pair(inner, amount.into()), memo);
        }

        fn open(ref self: ContractState, node: u32, amount: u64, inner: u256, memo: Span<felt252>) {
            self.receive(amount);
            let (epoch, net) = self.enter(node, amount);
            let entry: u256 = net.into()
                + epoch.into() * 0x10000000000000000
                + node.into() * 0x1000000000000000000000000;
            self.note(pair(inner, entry), memo);
        }

        fn stake(
            ref self: ContractState,
            node: u32,
            amount: u64,
            root: u256,
            markers: [u256; 2],
            notes: [u256; 2],
            memo: Span<felt252>,
            proof: Span<felt252>,
        ) {
            assert(self.roots.read((NOTES, root)), 'root');
            let [first, second] = markers;
            let [change, stake] = notes;
            self.spend(first);
            self.spend(second);
            let (epoch, net) = self.enter(node, amount);
            let words = array![
                self.context.read().into(), root, node.into(), epoch.into(), amount.into(),
                net.into(), first, second, change, stake, poseidon_hash_span(memo).into(),
            ];
            self.check(STAKE, words.span(), proof);
            self.emit(Moved { marker: first, node, epoch, amount });
            self.note(change, array![].span());
            self.note(stake, memo);
        }

        fn claim(
            ref self: ContractState,
            node: u32,
            amount: u64,
            roots: [u256; 2],
            marker: u256,
            notes: [u256; 2],
            destination: felt252,
            memo: Span<felt252>,
            proof: Span<felt252>,
        ) {
            let saved = self.saved.read(node);
            assert(saved.epoch == self.now() && amount != 0, 'roll the node');
            let burned = saved.burned(amount);
            let mut state = self.nodes.read(node);
            state.g -= amount;
            state.lp -= burned;
            self.nodes.write(node, state);
            let what = [amount.into(), burned.into(), destination.into()];
            self.reposition(saved.words().span(), what, roots, marker, notes, memo, proof);
            self.emit(Moved { marker, node, epoch: saved.epoch, amount });
            if destination == 0 {
                self.note(*notes.span()[1], array![].span());
            } else {
                self.covered();
                self.owed.write(self.owed.read() - amount);
                let to: ContractAddress = destination.try_into().unwrap();
                assert(to != get_contract_address(), 'destination');
                let token = IERC20Dispatcher { contract_address: self.token.read() };
                assert(token.transfer(to, amount.into()), 'transfer');
            }
        }

        fn refresh(
            ref self: ContractState,
            record: [u256; 5],
            at: u64,
            roots: [u256; 2],
            marker: u256,
            notes: [u256; 2],
            memo: Span<felt252>,
            proof: Span<felt252>,
        ) {
            assert(at != 0 && at <= self.trees.read(RECORDS).waiting, 'record');
            let before = self.lines.read((RECORDS, at - 1));
            assert(follow(before, record.span()) == self.lines.read((RECORDS, at)), 'record');
            let first = record.span().slice(0, 4);
            self.reposition(first, [0, 0, 0], roots, marker, notes, memo, proof);
            let place = (*record.span()[0]).high; // of the week and the node in the first word
            let epoch = (place % 0x100000000).try_into().unwrap();
            let node = (place / 0x100000000).try_into().unwrap();
            self.emit(Moved { marker, node, epoch, amount: 0 });
        }

        fn context(self: @ContractState) -> felt252 {
            self.context.read()
        }
        fn node(self: @ContractState, node: u32) -> (Node, Saved) {
            (self.nodes.read(node), self.saved.read(node))
        }
        fn tree(self: @ContractState, tree: u8) -> Tree {
            self.trees.read(tree)
        }
    }

    /// Continue the hash of a line with more words.
    fn follow(hash: felt252, words: Span<u256>) -> felt252 {
        let mut state = hash;
        for word in words {
            let (next, _, _) = hades_permutation(state, (*word).low.into(), (*word).high.into());
            state = next;
        }
        state
    }

    #[generate_trait]
    impl Parts of PartsTrait {
        fn now(self: @ContractState) -> u32 {
            ((get_block_timestamp() - self.start.read()) / self.length.read()).try_into().unwrap()
        }
        fn covered(self: @ContractState) {
            let token = IERC20Dispatcher { contract_address: self.token.read() };
            assert(token.balance_of(get_contract_address()) >= self.owed.read().into(), 'deficit');
        }
        fn receive(ref self: ContractState, amount: u64) {
            assert(amount != 0, 'amount');
            let token = IERC20Dispatcher { contract_address: self.token.read() };
            assert(
                token.transfer_from(get_caller_address(), get_contract_address(), amount.into()),
                'transfer',
            );
            self.owed.write(self.owed.read() + amount);
            self.covered();
        }
        /// Adds a stake to the running week. Returns the epoch that prices it and the net amount.
        fn enter(ref self: ContractState, node: u32, amount: u64) -> (u32, u64) {
            let saved = self.saved.read(node);
            assert(saved.node != 0 && saved.epoch == self.now(), 'roll the node');
            let fee = amount / 5;
            let mut state = self.nodes.read(node);
            state.waiting += amount - fee;
            state.fees += fee;
            self.nodes.write(node, state);
            (saved.epoch + 1, amount - fee)
        }
        /// Replaces a member's note by a position at the given record. `what` is the amount, the LP
        /// for it and the destination.
        fn reposition(
            ref self: ContractState,
            record: Span<u256>,
            what: [u256; 3],
            roots: [u256; 2],
            marker: u256,
            notes: [u256; 2],
            memo: Span<felt252>,
            proof: Span<felt252>,
        ) {
            let [note_root, saved_root] = roots;
            assert(self.roots.read((NOTES, note_root)), 'root');
            assert(self.roots.read((RECORDS, saved_root)), 'root');
            self.spend(marker);
            let [amount, burned, destination] = what;
            let [rest, cash] = notes;
            let mut words = array![
                self.context.read().into(), note_root, saved_root, self.zones.read(),
            ];
            words.append_span(record);
            let more = array![
                amount, burned, marker, rest, cash, destination, poseidon_hash_span(memo).into(),
            ];
            words.append_span(more.span());
            self.check(CLAIM, words.span(), proof);
            self.note(rest, memo);
        }
        fn spend(ref self: ContractState, marker: u256) {
            assert(marker < MODULUS && !self.spent.read(marker), 'spent');
            self.spent.write(marker, true);
        }
        fn note(ref self: ContractState, leaf: u256, memo: Span<felt252>) {
            assert(leaf != 0 && leaf < MODULUS, 'note');
            self.wait(NOTES, array![leaf].span());
            self.emit(Note { leaf, memo });
        }
        /// Puts a leaf at the end of the line.
        fn wait(ref self: ContractState, tree: u8, words: Span<u256>) {
            let mut state = self.trees.read(tree);
            let hash = follow(self.lines.read((tree, state.waiting)), words);
            state.waiting += 1;
            self.lines.write((tree, state.waiting), hash);
            self.trees.write(tree, state);
        }
        /// The proof starts with its digest of the words. The point follows from that digest and
        /// from the contract's own words, so the prover could not know it before choosing them.
        #[inline(never)]
        fn check(self: @ContractState, kind: u8, words: Span<u256>, proof: Span<felt252>) {
            let mut proof = proof;
            let low = *proof.pop_front().expect('digest');
            let high = *proof.pop_front().expect('digest');
            let mut seed = array![low, high];
            for word in words {
                seed.append((*word).low.into());
                seed.append((*word).high.into());
            }
            let point = poseidon_hash_span(seed.span());
            let digest = u256 { low: low.try_into().unwrap(), high: high.try_into().unwrap() };
            let statement = pair(pair(digest, point.into()), evaluate(words, point));
            let class_hash = self.verifiers.read(kind);
            let public = IGroth16VerifierBN254LibraryDispatcher { class_hash }
                .verify_groth16_proof_bn254(proof)
                .expect('proof');
            assert(public.len() == 1 && *public.at(0) == statement, 'statement');
        }
    }
}
