//! Public types and interface of the version 1 vault. See protocol/v1.
use starknet::{ClassHash, ContractAddress};
use crate::catalog::Entry;
use crate::settings::Settings;

// Proof kinds.
pub const SEAL: u8 = 1;
pub const MISSED: u8 = 2;
pub const COLLECT: u8 = 3;
pub const EXIT: u8 = 4;
pub const CHALLENGE: u8 = 5;
pub const KEYS: u8 = 6;
pub const LATE_AWARD: u8 = 7;
pub const LATE_CORRECTION: u8 = 8;
// Exit sources.
pub const ACCOUNT: u8 = 1;
pub const NOTES: u8 = 2;
pub const FORCED: u8 = 3;
// Decision types.
pub const ORDINARY: u8 = 0;
pub const CORRECTION: u8 = 1;
// Replaceable roles.
pub const OPERATOR: u8 = 0;
pub const REPLICA: u8 = 1;
// Status modes.
pub const NORMAL: u8 = 0;
pub const PAUSED: u8 = 1;
pub const FREEZE_DUE: u8 = 2;
pub const FROZEN: u8 = 3;
// Deposit states.
pub const WAITING: u8 = 1;
pub const CREDITED: u8 = 2;
pub const RETURNED: u8 = 3;
pub const REFUNDED: u8 = 4;

#[derive(Copy, Drop, Serde, PartialEq, starknet::Store)]
pub struct Point {
    pub x: u256,
    pub y: u256,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Target {
    pub address: ContractAddress,
    pub class_hash: ClassHash,
}
/// An operator's account and promise key. A replica's key is zero.
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Seat {
    pub address: ContractAddress,
    pub key: Point,
}
#[derive(Drop, Serde)]
pub struct Roles {
    pub funder: ContractAddress,
    pub issuer: ContractAddress,
    pub catalog: ContractAddress,
    pub guardian: ContractAddress,
    pub operators: Span<Seat>,
    pub replicas: Span<ContractAddress>,
}
/// What a close proposes. The proof constrains every field.
#[derive(Copy, Drop, Serde)]
pub struct Close {
    pub next_ledger_root: u256,
    pub next_total: u64,
    pub batch_root: u256,
    pub snapshot_root: u256,
    pub bulletin_root: u256,
    pub tickets_issued: u64,
    /// Bit `i` returns the day's deposit `i` to its payer.
    pub returned: u16,
    /// How many waiting decisions this close settles, oldest first.
    pub decisions: u32,
    pub markers: Span<u256>,
}
/// Everything a close takes from the vault, in statement order.
#[derive(Copy, Drop, Serde)]
pub struct DayInputs {
    pub sequence: u64,
    pub day: u32,
    pub ledger_root: u256,
    pub total: u64,
    pub catalog_root: u256,
    pub key_root: u256,
    pub inbox_root: u256,
    pub note_root: u256,
    pub funding: u64,
    pub deposits: Span<DepositInput>,
    pub refresh: Span<RefreshInput>,
    pub forced: Span<ForcedInput>,
    pub decisions: Span<DecisionInput>,
}
#[derive(Copy, Drop, Serde)]
pub struct DepositInput {
    pub amount: u64,
    pub target: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct RefreshInput {
    pub index: u32,
    pub subject: u256,
    pub view: Point,
}
#[derive(Copy, Drop, Serde)]
pub struct ForcedInput {
    pub index: u32,
    pub destination: ContractAddress,
}
#[derive(Copy, Drop, Serde)]
pub struct DecisionInput {
    pub number: u32,
    pub day: u32,
    pub kind: u8,
    pub amount: u64,
    pub snapshot_root: u256,
    pub score_root: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct Exit {
    pub source: u8,
    /// Any recorded root for source 2, otherwise zero.
    pub note_root: u256,
    pub key_root: u256,
    pub clock: u64,
    /// Always the full `exit_notes` places, unused ones zero.
    pub markers: Span<u256>,
    pub amount: u64,
    pub destination: ContractAddress,
    pub remainder_root: u256,
    /// What is left of each right, in the order of the markers, or zero.
    pub commitments: Span<u256>,
    /// Position plus one for source 3, otherwise zero.
    pub position: u32,
}
/// A member's public keys and the hash of the recovery secret.
#[derive(Copy, Drop, Serde)]
pub struct Keys {
    pub spend: Point,
    pub view: Point,
    pub recovery: u256,
}
/// What the vault owes. `total` less `paid_out` is the private ledger.
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Books {
    pub waiting: u64,
    pub returned: u64,
    pub funding: u64,
    pub corrections: u64,
    pub total: u64,
    pub paid_out: u64,
    pub tickets: u64,
}
#[derive(Copy, Drop, Serde)]
pub struct Custody {
    pub books: Books,
    pub surplus: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct Status {
    pub mode: u8,
    /// Oldest day without a close.
    pub day: u32,
    /// Closes accepted so far.
    pub sequence: u64,
    /// When the last close takes effect.
    pub effective_at: u64,
    /// From this moment anyone may freeze the vault.
    pub deadline: u64,
    pub ledger_root: u256,
    pub inbox_root: u256,
    pub cancelled: bool,
    pub frozen_at: u64,
}
#[derive(Copy, Drop, Serde)]
pub struct Profile {
    pub schema: u8,
    pub settings: Settings,
    pub rules: u256,
    pub context: u256,
    pub token: Target,
    pub router: Target,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Checkpoint {
    pub day: u32,
    pub ledger_root: u256,
    pub bulletin_root: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct Deposit {
    pub payer: ContractAddress,
    pub amount: u64,
    pub day: u32,
    pub target: u256,
    pub state: u8,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Decision {
    pub day: u32,
    pub kind: u8,
    pub amount: u64,
    pub score_root: u256,
    pub posted_at: u64,
    pub settled: bool,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Member {
    pub subject: u256,
    pub epoch: u32,
    pub view: Point,
    /// A close has processed the enrolment.
    pub active: bool,
    /// A key entry waits since `queued_at`.
    pub queued: bool,
    pub queued_at: u64,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct ForcedExit {
    pub destination: ContractAddress,
    pub clock: u64,
    pub requested_at: u64,
    pub waiting: bool,
}

#[starknet::interface]
pub trait IVault<T> {
    fn profile(self: @T) -> Profile;
    fn status(self: @T) -> Status;
    fn custody(self: @T) -> Custody;
    fn checkpoint(self: @T, sequence: u64) -> Checkpoint;
    fn snapshot_root(self: @T, day: u32) -> u256;
    fn catalog_root(self: @T, day: u32) -> u256;
    /// Entries of the latest published day.
    fn catalog(self: @T) -> (u32, Array<Entry>);
    fn key_root(self: @T) -> u256;
    fn key_leaf(self: @T, index: u32) -> u256;
    /// Current root and leaf count.
    fn note_tree(self: @T) -> (u256, u64);
    fn note_root_recorded(self: @T, root: u256) -> bool;
    fn is_spent(self: @T, marker: u256) -> bool;
    fn members(self: @T) -> u32;
    fn member(self: @T, index: u32) -> Member;
    fn forced_exit(self: @T, index: u32) -> ForcedExit;
    fn deposit_record(self: @T, number: u64) -> Deposit;
    /// Numbers of the oldest waiting and the next decision.
    fn decision_queue(self: @T) -> (u32, u32);
    fn decision(self: @T, number: u32) -> Decision;
    fn seat(self: @T, role: u8, slot: u8) -> Seat;
    fn day_inputs(self: @T, kind: u8, decisions: u32) -> DayInputs;
    /// The digests that replicas attest.
    fn close_statement(self: @T, kind: u8, close: Close) -> u256;
    fn award_statement(self: @T, number: u32, batch_root: u256, bulletin_root: u256) -> u256;

    fn deposit(ref self: T, amount: u64, target: u256) -> u64;
    fn refund(ref self: T, number: u64);
    fn fund_day(ref self: T, day: u32, amount: u64);
    fn refund_funding(ref self: T);
    fn publish_catalog(ref self: T, day: u32, entries: Span<Entry>);
    fn enrol(ref self: T, subject: u256, keys: Keys, proof: Span<felt252>) -> u32;
    fn change_keys(ref self: T, index: u32, keys: Keys, proof: Span<felt252>);

    fn confirm_decision(ref self: T, day: u32, kind: u8, amount: u64, score_root: u256);
    fn post_decision(ref self: T, day: u32, score_root: u256) -> u32;
    fn replace_decision(ref self: T, number: u32, score_root: u256);
    fn approve_correction(ref self: T, day: u32, amount: u64, score_root: u256);
    fn fund_correction(ref self: T, day: u32, amount: u64, score_root: u256) -> u32;

    fn attest_inbox(ref self: T, day: u32, inbox_root: u256);
    fn attest(ref self: T, statement: u256);
    fn lock(ref self: T, inbox_root: u256);
    fn challenge(ref self: T, proof: Span<felt252>);
    fn seal(ref self: T, close: Close, proof: Span<felt252>);
    fn close_missed(ref self: T, close: Close, proof: Span<felt252>);

    fn collect(
        ref self: T,
        note_root: u256,
        marker: u256,
        amount: u64,
        destination: ContractAddress,
        proof: Span<felt252>,
    );
    fn exit(ref self: T, exit: Exit, proof: Span<felt252>);

    fn pause(ref self: T);
    fn resume(ref self: T);
    fn freeze(ref self: T);
    fn award(ref self: T, number: u32, batch_root: u256, bulletin_root: u256, proof: Span<felt252>);
    /// The two others in the same role must both approve the same replacement.
    fn replace(ref self: T, role: u8, slot: u8, next: Seat);
}
