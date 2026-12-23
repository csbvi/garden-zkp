//! Stand-ins and helpers. The stand-in verifier accepts any claimed statement, so it lives only
//! here. Expected statements are built in the tests, never taken from the vault.
use core::poseidon::poseidon_hash_span;
use sepolia_asset::hashing::{chain, node};
use sepolia_asset::protocol::{
    Books, Close, Exit, FORCED, IVaultDispatcher, IVaultDispatcherTrait, IVaultSafeDispatcher,
    IVaultSafeDispatcherTrait, KEYS, Keys, MISSED, Point, Roles, SEAL, Seat, Target,
};
use sepolia_asset::settings::{Clock, DAILY, FULL, SHORT, Settings, SettingsTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global,
};
use starknet::ContractAddress;

pub const FIRST_DAY: u32 = 20000;
pub const FUNDER: felt252 = 1001;
pub const ISSUER: felt252 = 1002;
pub const CATALOG: felt252 = 1003;
pub const GUARDIAN: felt252 = 1004;
pub const OPERATORS: felt252 = 2000;
pub const REPLICAS: felt252 = 3000;
pub const PAYER: felt252 = 4001;
pub const PAYEE: felt252 = 4002;
pub const ANYONE: felt252 = 4003;

/// A proof is `[behaviour, low, high]`, where the last two are the claimed public input.
pub const CLAIM: felt252 = 0;
pub const REJECT: felt252 = 1;
pub const EXTRA_INPUT: felt252 = 2;
pub const NO_INPUT: felt252 = 3;
pub const REENTER: felt252 = 4;

#[starknet::contract]
mod StandInVerifier {
    use sepolia_asset::protocol::{IVaultDispatcher, IVaultDispatcherTrait};
    use sepolia_asset::router::IGroth16VerifierBN254;
    use starknet::get_caller_address;
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl Verifier of IGroth16VerifierBN254<ContractState> {
        fn verify_groth16_proof_bn254(
            self: @ContractState, full_proof_with_hints: Span<felt252>,
        ) -> Result<Span<u256>, felt252> {
            let mut fields = full_proof_with_hints;
            let behaviour = *fields.pop_front().unwrap();
            let claimed: u256 = Serde::deserialize(ref fields).unwrap();
            if behaviour == super::REJECT {
                return Err('not valid');
            } else if behaviour == super::EXTRA_INPUT {
                return Ok(array![claimed, claimed].span());
            } else if behaviour == super::NO_INPUT {
                return Ok(array![].span());
            } else if behaviour == super::REENTER {
                // The router calls this class as a library, so the caller is the vault.
                IVaultDispatcher { contract_address: get_caller_address() }.attest(1);
            }
            Ok(array![claimed].span())
        }
    }
}

#[starknet::interface]
pub trait IStandInAsset<T> {
    fn balance_of(self: @T, account: ContractAddress) -> u256;
    fn decimals(self: @T) -> u8;
    fn transfer(ref self: T, to: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
    fn mint(ref self: T, to: ContractAddress, amount: u256);
    fn burn(ref self: T, from: ContractAddress, amount: u256);
    /// 1 moves one unit less than asked, 2 calls the vault back.
    fn misbehave(ref self: T, how: u8);
}
#[starknet::contract]
mod StandInAsset {
    use sepolia_asset::protocol::{IVaultDispatcher, IVaultDispatcherTrait};
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        how: u8,
    }
    #[abi(embed_v0)]
    impl Asset of super::IStandInAsset<ContractState> {
        fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
            self.balances.read(account)
        }
        fn decimals(self: @ContractState) -> u8 {
            6
        }
        fn transfer(ref self: ContractState, to: ContractAddress, amount: u256) -> bool {
            self.send(get_caller_address(), to, amount)
        }
        fn transfer_from(
            ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
        ) -> bool {
            self.send(from, to, amount)
        }
        fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.balances.write(to, self.balances.read(to) + amount);
        }
        fn burn(ref self: ContractState, from: ContractAddress, amount: u256) {
            self.balances.write(from, self.balances.read(from) - amount);
        }
        fn misbehave(ref self: ContractState, how: u8) {
            self.how.write(how);
        }
    }
    #[generate_trait]
    impl Internal of InternalTrait {
        fn send(
            ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
        ) -> bool {
            if self.how.read() == 2 {
                IVaultDispatcher { contract_address: get_caller_address() }.attest(1);
            }
            let moved = if self.how.read() == 1 {
                amount - 1
            } else {
                amount
            };
            self.burn(from, moved);
            self.mint(to, moved);
            true
        }
    }
}

pub fn account(id: felt252) -> ContractAddress {
    id.try_into().unwrap()
}
pub fn point(x: u256) -> Point {
    Point { x, y: x + 1 }
}
pub fn proof(statement: u256) -> Span<felt252> {
    act(CLAIM, statement)
}
pub fn act(behaviour: felt252, statement: u256) -> Span<felt252> {
    array![behaviour, statement.low.into(), statement.high.into()].span()
}
/// Small sizes for quick tests.
pub fn small(clock: Clock) -> Settings {
    Settings {
        members: 4,
        nodes: 2,
        slots: 2,
        deposits: 3,
        refresh: 2,
        forced: 1,
        decisions: 2,
        exit_notes: 2,
        key_depth: 2,
        slot_depth: 1,
        note_depth: 8,
        clock,
        ..FULL,
    }
}
pub fn promise_key(slot: u8) -> Point {
    point(50 + slot.into() * 2)
}
pub fn roles() -> Roles {
    let mut operators = array![];
    let mut replicas = array![];
    for slot in 0_u8..3_u8 {
        operators
            .append(Seat { address: account(OPERATORS + slot.into()), key: promise_key(slot) });
        replicas.append(account(REPLICAS + slot.into()));
    }
    Roles {
        funder: account(FUNDER),
        issuer: account(ISSUER),
        catalog: account(CATALOG),
        guardian: account(GUARDIAN),
        operators: operators.span(),
        replicas: replicas.span(),
    }
}
pub fn router() -> Target {
    let class_hash = *declare("StandInVerifier").unwrap().contract_class().class_hash;
    let mut data = array![];
    array![class_hash, class_hash, class_hash, class_hash, class_hash, class_hash]
        .span()
        .serialize(ref data);
    let class = declare("ProofRouter").unwrap().contract_class();
    let (address, _) = class.deploy(@data).unwrap();
    Target { address, class_hash: *class.class_hash }
}
pub fn asset() -> Target {
    let class = declare("StandInAsset").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    Target { address, class_hash: *class.class_hash }
}
pub fn arguments(
    token: Target, router: Target, settings: Settings, roles: Roles,
) -> Array<felt252> {
    let mut data = array![];
    token.serialize(ref data);
    router.serialize(ref data);
    settings.serialize(ref data);
    roles.serialize(ref data);
    data
}

#[derive(Copy, Drop)]
pub struct T {
    pub vault: IVaultDispatcher,
    pub safe: IVaultSafeDispatcher,
    pub token: IStandInAssetDispatcher,
    pub settings: Settings,
    pub ctx: u256,
}

/// A vault deployed at the start of the first day, with money for the payer and the funder.
pub fn setup(settings: Settings) -> T {
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(FIRST_DAY.into() * settings.clock.day);
    let token = asset();
    let class = declare("GardenVault").unwrap().contract_class();
    let (address, _) = class.deploy(@arguments(token, router(), settings, roles())).unwrap();
    fill(connect(address, token.address, settings))
}
/// A vault and its asset at given addresses.
pub fn setup_at(
    vault: ContractAddress, asset: ContractAddress, settings: Settings, roles: Roles,
) -> T {
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(FIRST_DAY.into() * settings.clock.day);
    let class = declare("StandInAsset").unwrap().contract_class();
    class.deploy_at(@array![], asset).unwrap();
    let token = Target { address: asset, class_hash: *class.class_hash };
    let class = declare("GardenVault").unwrap().contract_class();
    class.deploy_at(@arguments(token, router(), settings, roles), vault).unwrap();
    fill(connect(vault, asset, settings))
}
fn fill(t: T) -> T {
    for owner in array![PAYER, FUNDER] {
        t.token.mint(account(owner), 1_000_000_000_000);
    }
    t
}
pub fn connect(vault: ContractAddress, token: ContractAddress, settings: Settings) -> T {
    let (address, asset): (felt252, felt252) = (vault.into(), token.into());
    let words = array![
        1, 'SN_SEPOLIA'_felt252.into(), address.into(), asset.into(), settings.rules(),
    ];
    T {
        vault: IVaultDispatcher { contract_address: vault },
        safe: IVaultSafeDispatcher { contract_address: vault },
        token: IStandInAssetDispatcher { contract_address: token },
        settings,
        ctx: chain('CTX', words.span()),
    }
}

pub fn subject(index: u32) -> u256 {
    100 + index.into()
}
pub fn keys(index: u32, epoch: u32) -> Keys {
    let base: u256 = (1000 * epoch + 10 * index).into();
    Keys { spend: point(base), view: point(base + 2), recovery: base + 4 }
}
pub fn key_leaf(index: u32, epoch: u32) -> u256 {
    let keys = keys(index, epoch);
    let words = array![
        index.into(), subject(index), epoch.into(), keys.spend.x, keys.spend.y, keys.view.x,
        keys.view.y, keys.recovery,
    ];
    chain('KEY', words.span())
}

#[generate_trait]
pub impl Steps of StepsTrait {
    fn by(self: T, who: felt252) -> T {
        start_cheat_caller_address(self.vault.contract_address, account(who));
        self
    }
    /// Move to a second of a day, both counted from the start of the first day.
    fn at(self: T, day: u32, second: u64) -> T {
        start_cheat_block_timestamp_global(self.time(day, second));
        self
    }
    fn time(self: T, day: u32, second: u64) -> u64 {
        (FIRST_DAY + day).into() * self.settings.clock.day + second
    }
    fn statement(self: T, kind: u8, words: Span<u256>) -> u256 {
        let mut fields = array![self.ctx, kind.into()];
        fields.append_span(words);
        chain('STATEMENT', fields.span())
    }
    fn deposit(self: T, amount: u64) -> u64 {
        self.by(PAYER).vault.deposit(amount, 77)
    }
    fn fund(self: T, amount: u64) {
        let day = self.vault.status().day;
        self.by(FUNDER).vault.fund_day(day, amount);
    }
    fn enrol_proof(self: T, index: u32) -> Span<felt252> {
        let words = array![index.into(), 0, key_leaf(index, 1), subject(index), 1];
        proof(self.statement(KEYS, words.span()))
    }
    fn enrol(self: T, index: u32) {
        let proof = self.enrol_proof(index);
        assert_eq!(self.by(CATALOG).vault.enrol(subject(index), keys(index, 1), proof), index);
    }
    fn change_proof(self: T, index: u32, epoch: u32) -> Span<felt252> {
        let (old, leaf) = (key_leaf(index, epoch - 1), key_leaf(index, epoch));
        let words = array![index.into(), old, leaf, subject(index), epoch.into()];
        proof(self.statement(KEYS, words.span()))
    }
    fn change(self: T, index: u32, epoch: u32) {
        let proof = self.change_proof(index, epoch);
        self.by(ANYONE).vault.change_keys(index, keys(index, epoch), proof);
    }
    fn confirm(self: T, day: u32, kind: u8, amount: u64, score_root: u256) {
        self.by(OPERATORS).vault.confirm_decision(FIRST_DAY + day, kind, amount, score_root);
        self.by(OPERATORS + 2).vault.confirm_decision(FIRST_DAY + day, kind, amount, score_root);
    }
    /// Post an ordinary decision for a day counted from the first.
    fn decide(self: T, day: u32, score_root: u256) -> u32 {
        self.confirm(day, 0, 0, score_root);
        self.by(ISSUER).vault.post_decision(FIRST_DAY + day, score_root)
    }
    fn correct(self: T, day: u32, amount: u64, score_root: u256) -> u32 {
        self.confirm(day, 1, amount, score_root);
        self.by(ISSUER).vault.approve_correction(FIRST_DAY + day, amount, score_root);
        self.by(FUNDER).vault.fund_correction(FIRST_DAY + day, amount, score_root)
    }
    fn agree(self: T, statement: u256) {
        self.by(REPLICAS).vault.attest(statement);
        self.by(REPLICAS + 1).vault.attest(statement);
        self.by(ANYONE);
    }
    fn hold(self: T, day: u32, inbox: u256) {
        self.by(REPLICAS).vault.attest_inbox(FIRST_DAY + day, inbox);
        self.by(REPLICAS + 1).vault.attest_inbox(FIRST_DAY + day, inbox);
        self.by(CATALOG);
    }
    fn lock(self: T, day: u32, inbox: u256) {
        self.at(day, self.settings.clock.lock).hold(day, inbox);
        self.vault.lock(inbox);
    }
    fn books(self: T) -> Books {
        self.vault.custody().books
    }
    /// A close of the open day with new markers and a balanced total. Returned deposits are
    /// taken off by the caller.
    fn plan(self: T, decisions: u32, tickets: u64) -> Close {
        let status = self.vault.status();
        let books = self.books();
        let first: u256 = 1_000_000 * (status.sequence + 1).into();
        let mut markers = array![];
        for slot in 0..self.settings.slots {
            markers.append(first + slot.into());
        }
        let (head, _) = self.vault.decision_queue();
        let mut next_total = books.total + books.funding + books.waiting - tickets;
        for number in head..head + decisions {
            next_total += self.vault.decision(number).amount;
        }
        Close {
            next_ledger_root: first + 100,
            next_total,
            batch_root: first + 101,
            snapshot_root: first + 102,
            bulletin_root: first + 103,
            tickets_issued: tickets,
            returned: 0,
            decisions,
            markers: markers.span(),
        }
    }
    /// Attest and submit. The statement comes from the vault here. `rules::busy_day` and the
    /// story build every word themselves.
    fn close(self: T, kind: u8, close: Close) {
        let statement = self.vault.close_statement(kind, close);
        self.agree(statement);
        if kind == SEAL {
            self.vault.seal(close, proof(statement));
        } else {
            self.vault.close_missed(close, proof(statement));
        }
    }
    #[feature("safe_dispatcher")]
    fn try_close(self: T, kind: u8, close: Close) -> Result<(), Array<felt252>> {
        // Without a statement the call itself must still give the reason.
        let statement = self.safe.close_statement(kind, close).unwrap_or(1);
        self.agree(statement);
        if kind == SEAL {
            self.safe.seal(close, proof(statement))
        } else {
            self.safe.close_missed(close, proof(statement))
        }
    }
    /// Close the open day, which is `day` counted from the first, as missed.
    fn miss(self: T, day: u32) {
        self.at(day + 1, 0).close(MISSED, self.plan(0, 0));
    }
    /// Lock and seal a day.
    fn seal(self: T, day: u32, decisions: u32) {
        self.lock(day, 9);
        self.at(day, self.settings.clock.challenge_end).close(SEAL, self.plan(decisions, 0));
    }
    /// The first `count` members are active once this returns, on the second day.
    fn members(self: T, count: u32) {
        for index in 0..count {
            self.enrol(index);
        }
        self.miss(0);
    }
    /// As `members`, with one million units credited on the first day.
    fn funded_members(self: T, count: u32) {
        self.deposit(1_000_000);
        self.members(count);
    }
    /// Freeze at the first possible moment.
    fn freeze(self: T) {
        start_cheat_block_timestamp_global(self.vault.status().deadline);
        self.by(ANYONE).vault.freeze();
    }
    fn request(self: T, index: u32, clock: u64) -> Exit {
        Exit {
            source: FORCED,
            note_root: 0,
            key_root: self.vault.key_root(),
            clock,
            markers: array![0, 0].span(),
            amount: 0,
            destination: account(PAYEE),
            remainder_root: 0,
            commitments: array![0, 0].span(),
            position: index + 1,
        }
    }
    /// An exit of source 1 or 2 with one right, signed at `clock`.
    fn leave(self: T, source: u8, marker: u256, amount: u64, clock: u64) -> Exit {
        let (root, _) = self.vault.note_tree();
        let note_root = if source == 2 {
            root
        } else {
            0
        };
        let markers = array![marker, 0].span();
        Exit { source, note_root, markers, amount, position: 0, ..self.request(0, clock) }
    }
    fn exit_statement(self: T, exit: Exit) -> u256 {
        let status = self.vault.status();
        let to: felt252 = exit.destination.into();
        let mut words = array![exit.source.into()];
        if exit.source == 1 {
            words.append(status.ledger_root);
            words.append(status.sequence.into());
        } else {
            words.append(0);
            words.append(0);
        }
        words.append(exit.note_root);
        words.append(exit.key_root);
        words.append(exit.clock.into());
        words.append_span(exit.markers);
        words.append(exit.amount.into());
        words.append(to.into());
        words.append(exit.remainder_root);
        words.append_span(exit.commitments);
        words.append(exit.position.into());
        self.statement(4, words.span())
    }
    fn exit(self: T, exit: Exit) {
        self.by(ANYONE).vault.exit(exit, proof(self.exit_statement(exit)));
    }
    #[feature("safe_dispatcher")]
    fn try_exit(self: T, exit: Exit) -> Result<(), Array<felt252>> {
        self.by(ANYONE).safe.exit(exit, proof(self.exit_statement(exit)))
    }
    fn collect_statement(
        self: T, root: u256, marker: u256, amount: u64, to: ContractAddress,
    ) -> u256 {
        let to: felt252 = to.into();
        self.statement(3, array![root, marker, amount.into(), to.into()].span())
    }
    #[feature("safe_dispatcher")]
    fn try_collect(self: T, marker: u256, amount: u64) -> Result<(), Array<felt252>> {
        let (root, _) = self.vault.note_tree();
        let to = account(PAYEE);
        let proof = proof(self.collect_statement(root, marker, amount, to));
        self.by(ANYONE).safe.collect(root, marker, amount, to, proof)
    }
    fn collect(self: T, marker: u256, amount: u64) {
        self.try_collect(marker, amount).unwrap();
    }
    /// What a late award's statement must be.
    fn award_statement(
        self: T, number: u32, snapshot: u256, funding: u64, batch: u256, bulletin: u256,
    ) -> u256 {
        let decision = self.vault.decision(number);
        let words = array![
            number.into(), decision.day.into(), decision.score_root, snapshot,
            self.vault.status().ledger_root, self.vault.catalog_root(decision.day), funding.into(),
            decision.amount.into(), batch, bulletin,
        ];
        self.statement(7 + decision.kind, words.span())
    }
    fn balance(self: T, who: felt252) -> u256 {
        self.token.balance_of(account(who))
    }
    fn held(self: T) -> u256 {
        self.token.balance_of(self.vault.contract_address)
    }
    /// A digest of everything the vault shows.
    #[feature("safe_dispatcher")]
    fn print(self: T) -> felt252 {
        let mut data = array![];
        let v = self.vault;
        v.status().serialize(ref data);
        if let Ok(custody) = self.safe.custody() {
            custody.serialize(ref data);
        }
        v.note_tree().serialize(ref data);
        v.key_root().serialize(ref data);
        v.catalog().serialize(ref data);
        let members = v.members();
        members.serialize(ref data);
        for index in 0..members {
            v.member(index).serialize(ref data);
            v.forced_exit(index).serialize(ref data);
        }
        let mut number = 0;
        while let Ok(deposit) = self.safe.deposit_record(number) {
            deposit.serialize(ref data);
            number += 1;
        }
        let (head, next) = v.decision_queue();
        head.serialize(ref data);
        for number in 0..next {
            v.decision(number).serialize(ref data);
        }
        for slot in 0_u8..3_u8 {
            v.seat(0, slot).serialize(ref data);
            v.seat(1, slot).serialize(ref data);
        }
        self.held().serialize(ref data);
        poseidon_hash_span(data.span())
    }
    /// The call failed for this reason and changed nothing since `before`.
    fn refused<R, +Drop<R>>(
        self: T, before: felt252, result: Result<R, Array<felt252>>, reason: felt252,
    ) {
        refused(result, reason);
        assert(self.print() == before, 'state changed');
    }
}
pub fn refused<R, +Drop<R>>(result: Result<R, Array<felt252>>, reason: felt252) {
    match result {
        Ok(_) => {
            println!("accepted, expected {reason}");
            assert(false, 'accepted');
        },
        Err(data) => {
            let mut found = false;
            for word in data.span() {
                found = found || *word == reason;
            }
            if !found {
                println!("expected {reason}, found {data:?}");
                assert(false, 'another reason');
            }
        },
    }
}
pub fn clocks() -> Array<Settings> {
    array![small(DAILY), small(SHORT)]
}
/// The root over these leaves at this depth, without any stored empty root.
pub fn root_with(leaves: Span<u256>, depth: u32) -> u256 {
    let mut row = array![];
    row.append_span(leaves);
    let mut width = 1_u32;
    for _ in 0..depth {
        width *= 2;
    }
    while row.len() < width {
        row.append(0);
    }
    while row.len() > 1 {
        let mut above = array![];
        for place in 0..row.len() / 2 {
            above.append(node(*row.at(2 * place), *row.at(2 * place + 1)));
        }
        row = above;
    }
    let root = row.at(0);
    *root
}
