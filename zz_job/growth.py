"""Rough upper-bound versions of the vault with the planned additions. Never deployed."""
import re, sys
from pathlib import Path

HEAD = '''
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Settings {
    pub supply: u256, pub admission: u64, pub lock: u64, pub lock_end: u64,
    pub challenge: u64, pub seal: u64, pub grace: u64, pub day: u64,
}
#[starknet::interface]
pub trait IGrowth<T> {
    fn settings(self: @T) -> Settings;
    fn resume(ref self: T);
    fn note_root_known(self: @T, root: u256) -> bool;
    fn spend_recorded(ref self: T, payment: super::protocol::Payment, root: u256, key: u256, proof: Span<felt252>);
}
'''
TREE_TRAIT = '''
#[starknet::interface]
pub trait ITrees<T> {
    fn tree_state(self: @T) -> (u64, u256, u256);
    fn set_key(ref self: T, index: u32, old: u256, next: u256, siblings: Span<u256>, marker: felt252, proof: Span<felt252>);
    fn statement_digest(self: @T, outcome: super::protocol::Outcome, missed: bool) -> u256;
}
fn hash_words(words: Span<felt252>) -> u256 {
    let mut state: u256 = 0;
    for word in words {
        state = garaga::hashes::poseidon_bn254::poseidon_hash_2(state, (*word).into());
    }
    state
}
fn path(mut index: u32, leaf: u256, siblings: Span<u256>) -> u256 {
    let mut node = leaf;
    for sibling in siblings {
        node = if index % 2 == 0 {
            garaga::hashes::poseidon_bn254::poseidon_hash_2(node, *sibling)
        } else {
            garaga::hashes::poseidon_bn254::poseidon_hash_2(*sibling, node)
        };
        index = index / 2;
    }
    node
}
'''
GROWTH = '''
    #[abi(embed_v0)]
    impl Growth of super::IGrowth<ContractState> {
        fn settings(self: @ContractState) -> super::Settings {
            self.settings.read()
        }
        fn resume(ref self: ContractState) {
            self.guard.start();
            assert(get_caller_address() == self.roles.read().guardian, 'guardian');
            assert(self.paused.read() && !self.frozen.read(), 'not paused');
            assert(get_block_timestamp() < self.deadline(), 'freeze due');
            self.paused.write(false);
            self.guard.end();
        }
        fn note_root_known(self: @ContractState, root: u256) -> bool {
            self.known_roots.read(root)
        }
        fn spend_recorded(
            ref self: ContractState, payment: Payment, root: u256, key: u256, proof: Span<felt252>,
        ) {
            self.guard.start();
            self.covered();
            assert(self.known_roots.read(root), 'unknown notes');
            assert(self.key_until.read(key) > get_block_timestamp(), 'old key root');
            let cp = self.history.read(self.latest.read());
            assert(
                self.frozen.read()
                    && payment.clock >= cp.effective_at
                    && payment.clock <= get_block_timestamp(),
                'activation',
            );
            let mut fields = self.domain(4);
            cp.ledger_root.serialize(ref fields);
            root.serialize(ref fields);
            key.serialize(ref fields);
            payment.serialize(ref fields);
            let digest = self.verify(fields.span(), proof);
            self.consume(payment.marker);
            self.ledger.write(self.ledger.read() - payment.amount);
            if payment.successor != 0 {
                self.certified(digest);
                APPEND
            }
            self.pay(payment.to, payment.amount, payment.marker);
            self.guard.end();
        }
    }
'''
TREES = '''
    fn append_note(ref self: ContractState, leaf: u256) {
        let count = self.note_count.read();
        let mut index = count;
        let mut node = leaf;
        for level in 0_u32..20_u32 {
            let zero = self.zeros.read(level);
            if index % 2 == 0 {
                self.frontier.write(level, node);
                node = garaga::hashes::poseidon_bn254::poseidon_hash_2(node, zero);
            } else {
                node = garaga::hashes::poseidon_bn254::poseidon_hash_2(self.frontier.read(level), node);
            }
            index = index / 2;
        }
        self.note_count.write(count + 1);
        self.note_root.write(node);
        self.known_roots.write(node, true);
    }
    #[abi(embed_v0)]
    impl Trees of super::ITrees<ContractState> {
        fn tree_state(self: @ContractState) -> (u64, u256, u256) {
            (self.note_count.read(), self.note_root.read(), self.authority.read())
        }
        fn set_key(
            ref self: ContractState, index: u32, old: u256, next: u256, siblings: Span<u256>,
            marker: felt252, proof: Span<felt252>,
        ) {
            self.guard.start();
            assert(siblings.len() == 10 && index < 1024, 'key path');
            assert(super::path(index, old, siblings) == self.authority.read(), 'key leaf');
            let root = super::path(index, next, siblings);
            let mut fields = self.domain(6);
            old.serialize(ref fields);
            next.serialize(ref fields);
            fields.append(marker);
            self.verify(fields.span(), proof);
            self.consume(marker);
            self.key_until.write(self.authority.read(), get_block_timestamp() + 604800);
            self.authority.write(root);
            self.guard.end();
        }
        fn statement_digest(self: @ContractState, outcome: Outcome, missed: bool) -> u256 {
            super::hash_words(self.vector(outcome, missed, self.prior_decisions()))
        }
    }
'''

def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)

def build(source, name, trees):
    text = once(source, "pub mod GardenVault {", f"pub mod {name} " + "{")
    text = re.sub(r"use super::super::protocol::\{.*?\};", '''use super::super::protocol::{
        Catalog, Checkpoint, Custody, IGardenReadV1, IVault, Outcome, Payment, Profile, Roles,
        Status, Target, read_id,
    };''', text, count=1, flags=re.S)
    cut = text.index("component!(")
    head, body = text[:cut], text[cut:]
    for const in ("ADMISSION", "CHALLENGE", "LOCK_END", "LOCK", "GRACE", "SEAL", "DAY"):
        body = re.sub(rf"(?<!')\b{const}\b(?!')", f"self.settings.read().{const.lower()}", body)
    text = head + body
    text = once(text, "        initial: Catalog,\n    ) {", "        initial: Catalog,\n        settings: super::Settings,\n    ) {\n        self.settings.write(settings);")
    text = once(text, "== 1000000000", "== settings.supply")
    state = '''        authorities: Map<u256, bool>,
        settings: super::Settings,
        locked_authority: u256,
        known_roots: Map<u256, bool>,
        key_until: Map<u256, u64>,
'''
    if trees:
        state += '''        note_count: u64,
        note_root: u256,
        frontier: Map<u32, u256>,
        zeros: Map<u32, u256>,
'''
    text = once(text, "        authorities: Map<u256, bool>,\n", state)
    text = once(text, "self.inbox.write(inbox);", "self.inbox.write(inbox);\n            self.locked_authority.write(self.authority.read());")
    text = once(text, "self.authority.read().serialize(ref fields);\n            fields.append(effective.into());",
                "let key_root = if missed { self.authority.read() } else { self.locked_authority.read() };\n            key_root.serialize(ref fields);\n            fields.append(effective.into());")
    assert text.rstrip().endswith("}")
    text = text.rstrip()[:-1]
    append = "append_note(ref self, payment.successor);" if trees else "self.known_roots.write(payment.successor, true);"
    text += GROWTH.replace("APPEND", append)
    if trees:
        text += TREES
        text = once(text, "self.latest.write(sequence);", "self.latest.write(sequence);\n            append_note(ref self, outcome.next_root);")
    text += "}\n"
    return HEAD + (TREE_TRAIT if trees else "") + text

if __name__ == "__main__":
    source, target = map(Path, sys.argv[1:])
    source = source.read_text()
    (target / "grown.cairo").write_text(build(source, "GrownVault", False))
    (target / "treed.cairo").write_text(build(source, "TreeVault", True))
    with (target / "lib.cairo").open("a") as lib:
        lib.write("pub mod grown;\npub mod treed;\n")
