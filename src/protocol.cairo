//! Provisional public interfaces for synthetic assets.
use starknet::{ClassHash, ContractAddress};

pub const DAY: u64 = 86400;
pub const ADMISSION: u64 = 72000;
pub const LOCK: u64 = 75600;
pub const LOCK_END: u64 = 77400;
pub const CHALLENGE: u64 = 79200;
pub const SEAL: u64 = 82800;
pub const GRACE: u64 = 172800;

#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Profile {
    pub chain: felt252,
    pub vault: ContractAddress,
    pub asset: ContractAddress,
    pub rules_hash: u256,
    pub proof_profile: u32,
    pub schema: u32,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Checkpoint {
    pub digest: felt252,
    pub ledger_root: u256,
    pub catalog_root: u256,
    pub disposition_root: u256,
    pub effective_at: u64,
    pub previous_digest: felt252,
    pub recovery_root: u256,
    pub ticket_root: u256,
    pub archive_digest: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct Status {
    pub mode: u8,
    pub latest_sequence: u64,
    pub active_sequence: u64,
    pub next_deadline: u64,
}
#[derive(Copy, Drop, Serde)]
pub struct Outcome {
    pub next_root: u256,
    pub next_ledger_total: u64,
    pub disposition_root: u256,
    pub ticket_root: u256,
    pub tickets_issued: u64,
    pub recovery_root: u256,
    pub archive_digest: u256,
}
#[derive(Copy, Drop, Serde)]
pub struct Payment {
    pub sequence: u64,
    pub marker: felt252,
    pub to: ContractAddress,
    pub amount: u64,
    pub successor: u256,
    pub successor_archive: u256,
    pub clock: u64,
}
#[derive(Copy, Drop, Serde)]
pub struct Custody {
    pub deposits: u64,
    pub funding: u64,
    pub ledger: u64,
    pub tickets: u64,
    pub surplus: u256,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Catalog {
    pub nodes: u256,
    pub eligible: u256,
    pub offers: u256,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Target {
    pub address: ContractAddress,
    pub class_hash: ClassHash,
}
#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct Roles {
    pub funder: ContractAddress,
    pub issuer: ContractAddress,
    pub catalog: ContractAddress,
    pub guardian: ContractAddress,
    pub replica_a: ContractAddress,
    pub replica_b: ContractAddress,
    pub replica_c: ContractAddress,
}
#[starknet::interface]
pub trait IGardenReadV1<T> {
    fn profile(self: @T) -> Profile;
    fn checkpoint(self: @T, sequence: u64) -> Checkpoint;
    fn status(self: @T) -> Status;
    fn receipt_status(self: @T, key: felt252) -> u8;
}

/// SRC-5 uses expanded structure signatures, including both limbs of u256.
pub fn read_id() -> felt252 {
    let a: u256 = selector!(
        "profile()->(felt252,ContractAddress,ContractAddress,(u128,u128),u32,u32)",
    )
        .into();
    let b: u256 = selector!(
        "checkpoint(u64)->(felt252,(u128,u128),(u128,u128),(u128,u128),u64,felt252,(u128,u128),(u128,u128),(u128,u128))",
    )
        .into();
    let c: u256 = selector!("status()->(u8,u64,u64,u64)").into();
    let d: u256 = selector!("receipt_status(felt252)->u8").into();
    (a ^ b ^ c ^ d).try_into().unwrap()
}
#[starknet::interface]
pub trait IVerifier<T> {
    /// Return exactly one Poseidon digest of the input vector, only on verified success.
    fn verify(self: @T, statement: Span<felt252>, proof: Span<felt252>) -> felt252;
}
#[starknet::interface]
pub trait IVault<T> {
    fn custody(self: @T) -> Custody;
    fn dependencies(self: @T) -> (Target, Target);
    fn deposit(ref self: T, id: felt252, amount: u64, target: felt252) -> felt252;
    fn fund_day(ref self: T, id: felt252, day: u32, amount: u64) -> felt252;
    fn approve_correction(
        ref self: T, original: u32, adjustment: felt252, amount: u64, basis: felt252,
    );
    fn fund_correction(
        ref self: T, id: felt252, amount: u64, original: u32, adjustment: felt252,
    ) -> felt252;
    fn catalog_at(self: @T, day: u32) -> Catalog;
    fn publish_catalog(ref self: T, day: u32, snapshot: Catalog);
    fn post_decision(ref self: T, day: u32, commitment: felt252);
    fn lock_inputs(ref self: T, inbox: u256);
    fn challenge(ref self: T, marker: felt252, proof: Span<felt252>);
    fn attest(ref self: T, digest: felt252);
    fn close_statement(self: @T, outcome: Outcome, missed: bool) -> Span<felt252>;
    fn seal(ref self: T, outcome: Outcome, proof: Span<felt252>);
    fn catch_up(ref self: T, outcome: Outcome, proof: Span<felt252>);
    fn pause(ref self: T);
    fn freeze(ref self: T);
    fn refund_uncredited(ref self: T, key: felt252);
    fn collect(ref self: T, payment: Payment, proof: Span<felt252>);
    fn spend_frozen(ref self: T, payment: Payment, proof: Span<felt252>);
    fn rotate_authority(ref self: T, next: u256, marker: felt252, proof: Span<felt252>);
    fn terminal_statement(
        self: @T, day: u32, correction: felt252, award_root: u256, archive_digest: u256,
    ) -> Span<felt252>;
    fn complete_frozen(
        ref self: T,
        day: u32,
        correction: felt252,
        award_root: u256,
        archive_digest: u256,
        proof: Span<felt252>,
    );
}
#[starknet::interface]
pub trait IReader<T> {
    fn consume(ref self: T, sequence: u64) -> felt252;
    fn observed(self: @T, sequence: u64) -> felt252;
}
