use core::poseidon::poseidon_hash_span;
use openzeppelin_interfaces::erc20::{
    IERC20Dispatcher, IERC20DispatcherTrait, IERC20SafeDispatcher, IERC20SafeDispatcherTrait,
};
use sepolia_asset::protocol::{
    DAY, IGardenReadV1Dispatcher, IGardenReadV1DispatcherTrait, IReaderDispatcher,
    IReaderDispatcherTrait, IReaderSafeDispatcher, IReaderSafeDispatcherTrait, IVaultDispatcher,
    IVaultDispatcherTrait, IVaultSafeDispatcher, IVaultSafeDispatcherTrait, Outcome, Payment,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, start_mock_call,
    stop_cheat_caller_address, stop_mock_call,
};
use starknet::ContractAddress;

fn address(n: felt252) -> ContractAddress {
    n.try_into().unwrap()
}

#[derive(Copy, Drop)]
struct Test {
    token: IERC20Dispatcher,
    read: IGardenReadV1Dispatcher,
    vault: IVaultDispatcher,
    safe: IVaultSafeDispatcher,
    verifier: ContractAddress,
    reader: IReaderDispatcher,
}

fn as_user(t: Test, id: felt252) {
    start_cheat_caller_address(t.vault.contract_address, address(id));
}
fn now(at: u64) {
    start_cheat_block_timestamp_global(2 * DAY + at);
}

fn setup() -> Test {
    now(0);
    start_cheat_chain_id_global('SN_SEPOLIA');
    let asset_class = declare("TestAsset").unwrap().contract_class();
    let (asset, _) = asset_class.deploy(@array![101]).unwrap();
    // Only the test harness can intercept this otherwise absent verifier endpoint.
    let (verifier, _) = asset_class.deploy(@array![999]).unwrap();
    let asset_hash: felt252 = (*asset_class.class_hash).into();
    let class = declare("GardenVault").unwrap().contract_class();
    let calldata = array![
        asset.into(), asset_hash, verifier.into(), asset_hash, 42, 0, 7, 0, 101, 102, 103, 104, 201,
        202, 203, 31, 0, 32, 0, 33, 0,
    ];
    let (contract_address, _) = class.deploy(@calldata).unwrap();
    let reader_class = declare("CheckpointReader").unwrap().contract_class();
    let (reader_addr, _) = reader_class
        .deploy(@array![contract_address.into(), (*class.class_hash).into(), 42, 0])
        .unwrap();
    let token = IERC20Dispatcher { contract_address: asset };
    start_cheat_caller_address(asset, address(101));
    assert!(token.approve(contract_address, 1_000_000_000));
    stop_cheat_caller_address(asset);
    let t = Test {
        token,
        read: IGardenReadV1Dispatcher { contract_address },
        vault: IVaultDispatcher { contract_address },
        safe: IVaultSafeDispatcher { contract_address },
        verifier,
        reader: IReaderDispatcher { contract_address: reader_addr },
    };
    as_user(t, 101);
    t
}
fn result(ledger: u64, tickets: u64) -> Outcome {
    Outcome {
        next_root: 13,
        next_ledger_total: ledger,
        disposition_root: 14,
        ticket_root: 15,
        tickets_issued: tickets,
        recovery_root: 16,
        archive_digest: 17,
    }
}
fn lock(t: Test) {
    now(75600);
    as_user(t, 103);
    t.vault.lock_inputs(11);
}
fn approve(t: Test, out: Outcome, catch_up: bool) {
    let hash = poseidon_hash_span(t.vault.close_statement(out, catch_up));
    as_user(t, 201);
    t.vault.attest(hash);
    as_user(t, 202);
    t.vault.attest(hash);
    start_mock_call(t.verifier, selector!("verify"), hash);
    as_user(t, 500);
}
#[test]
#[feature("safe_dispatcher")]
fn custody_and_refund() {
    let t = setup();
    let key = t.vault.deposit(1, 240, 8);
    assert_eq!(t.vault.deposit(1, 240, 8), key);
    assert!(t.safe.deposit(1, 241, 8).is_err());
    assert!(t.safe.deposit(1, 240, 9).is_err());
    assert!(t.safe.deposit(2, 0, 8).is_err());
    assert_eq!(t.token.balance_of(t.vault.contract_address), 240);
    as_user(t, 102);
    assert!(t.safe.deposit(1, 240, 8).is_err());
    assert!(t.safe.fund_day(1, 2, 240).is_err());
    start_cheat_caller_address(t.token.contract_address, address(101));
    assert!(t.token.transfer(t.vault.contract_address, 10));
    stop_cheat_caller_address(t.token.contract_address);
    assert_eq!(t.vault.custody().surplus, 10);
    now(3 * DAY - 1);
    assert!(t.safe.freeze().is_err());
    now(3 * DAY);
    t.vault.freeze();
    assert!(t.safe.freeze().is_err());
    t.vault.refund_uncredited(key);
    assert!(t.safe.refund_uncredited(key).is_err());
    assert_eq!(t.token.balance_of(address(101)), 999999990);
    assert_eq!(t.token.balance_of(t.vault.contract_address), 10);
}
// A relay can pay for execution. It cannot redirect a refund. Caller changes model
// authenticated calls at the contract boundary, without assuming any account implementation.
#[test]
#[feature("safe_dispatcher")]
fn independent_payer_recovers_exactly_once_after_freeze() {
    let t = setup();
    let payer_id = 0xd416d20d04228e74144b9a57564fd27003f373d9715a96c12c88e2dec8d317;
    let payer = address(payer_id);
    let vault = t.vault.contract_address;
    let token = t.token.contract_address;
    let amount: u64 = 12345678;
    let units: u256 = amount.into();
    let id = 0x616;
    let target = 0x771;

    start_cheat_caller_address(token, address(101));
    assert!(t.token.approve(vault, 0));
    assert!(t.token.transfer(payer, units));
    start_cheat_caller_address(token, payer);
    assert!(t.token.approve(vault, units));
    stop_cheat_caller_address(token);

    as_user(t, payer_id);
    assert_eq!(t.token.allowance(payer, vault), units);
    let key = t.vault.deposit(id, amount, target);
    let recovered = poseidon_hash_span(
        array!['RECEIPT', vault.into(), token.into(), payer_id, 1, id].span(),
    );
    assert_eq!(key, recovered);
    assert_eq!(t.read.receipt_status(recovered), 1);
    assert_eq!(t.token.allowance(payer, vault), 0);
    assert_eq!(t.token.balance_of(payer), 0);
    assert_eq!(t.token.balance_of(vault), units);
    assert_eq!(t.vault.deposit(id, amount, target), recovered);
    assert!(t.safe.deposit(id, amount + 1, target).is_err());
    assert!(t.safe.deposit(id, amount, target + 1).is_err());
    assert_eq!(t.vault.custody().deposits, amount);

    // The submitting party needs only the key. No proof or application response is used.
    as_user(t, 501);
    assert!(t.safe.refund_uncredited(recovered).is_err());
    now(3 * DAY - 1);
    assert!(t.safe.freeze().is_err());
    now(3 * DAY);
    t.vault.freeze();
    assert!(t.safe.refund_uncredited(recovered + 1).is_err());
    t.vault.refund_uncredited(recovered);
    assert_eq!(t.read.receipt_status(recovered), 3);
    assert_eq!(t.vault.custody().deposits, 0);
    assert_eq!(t.token.balance_of(vault), 0);
    assert_eq!(t.token.balance_of(payer), units);
    assert_eq!(t.token.balance_of(address(501)), 0);
    assert_eq!(t.token.balance_of(address(target)), 0);
    assert!(t.safe.refund_uncredited(recovered).is_err());
    assert_eq!(t.token.allowance(payer, vault), 0);

    // Only the payer can initiate the next transfer without a delegated allowance.
    let checked = IERC20SafeDispatcher { contract_address: token };
    start_cheat_caller_address(token, address(501));
    assert!(checked.transfer_from(payer, address(501), units).is_err());
    start_cheat_caller_address(token, payer);
    assert!(t.token.transfer(address(1), units));
    stop_cheat_caller_address(token);
    assert_eq!(t.token.balance_of(payer), 0);
    assert_eq!(t.token.balance_of(address(1)), units);
    assert_eq!(t.token.balance_of(address(101)) + units, t.token.total_supply());
    let v: felt252 = vault.into();
    let a: felt252 = token.into();
    println!("refund fixture {} {} {} {} {}", v, a, payer_id, recovered, amount);
}

#[test]
#[feature("safe_dispatcher")]
fn forwarded_deposit_refunds_only_the_immediate_caller() {
    let t = setup();
    let forwarder = address(702);
    let token = t.token.contract_address;
    let vault = t.vault.contract_address;
    start_cheat_caller_address(token, address(101));
    assert!(t.token.transfer(forwarder, 17));
    start_cheat_caller_address(token, forwarder);
    assert!(t.token.approve(vault, 17));
    stop_cheat_caller_address(token);
    as_user(t, 702);
    let forwarded = t.vault.deposit(9, 17, 101);
    as_user(t, 101);
    let direct = t.vault.deposit(9, 17, 101);
    assert!(direct != forwarded);
    now(3 * DAY);
    as_user(t, 503);
    t.vault.freeze();
    t.vault.refund_uncredited(forwarded);
    assert_eq!(t.token.balance_of(forwarder), 17);
    assert_eq!(t.token.balance_of(address(101)), 999999966);
    assert_eq!(t.read.receipt_status(direct), 1);
    t.vault.refund_uncredited(direct);
    assert_eq!(t.token.balance_of(address(101)), 999999983);
    assert_eq!(t.token.balance_of(address(503)), 0);
    assert_eq!(t.token.balance_of(vault), 0);
    assert_eq!(t.vault.custody().deposits, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn seal_consumed_only_after_activation() {
    let t = setup();
    let key = t.vault.deposit(1, 355000, 8);
    now(72000);
    assert!(t.safe.deposit(2, 1, 8).is_err());
    as_user(t, 103);
    now(75599);
    assert!(t.safe.lock_inputs(11).is_err());
    lock(t);
    assert!(t.safe.lock_inputs(12).is_err());
    let out = result(355000, 0);
    let proof = array![1].span();
    approve(t, out, false);
    now(79199);
    assert!(t.safe.seal(out, proof).is_err());
    now(79200);
    assert!(t.safe.seal(result(355001, 0), proof).is_err());
    t.vault.seal(out, proof);
    assert!(t.safe.seal(out, proof).is_err());
    assert_eq!(t.read.status().active_sequence, 0);
    assert_eq!(t.read.status().latest_sequence, 1);
    let observer = IReaderSafeDispatcher { contract_address: t.reader.contract_address };
    now(DAY - 1);
    assert!(observer.consume(1).is_err());
    now(DAY);
    assert_eq!(t.read.status().active_sequence, 1);
    assert_eq!(t.reader.consume(1), t.read.checkpoint(1).digest);
    assert!(observer.consume(1).is_err());
    now(4 * DAY);
    as_user(t, 501);
    t.vault.freeze();
    assert_eq!(t.read.receipt_status(key), 2);
    assert!(t.safe.refund_uncredited(key).is_err());
    assert_eq!(t.token.balance_of(t.vault.contract_address), 355000);
    assert_eq!(t.vault.custody().ledger, 355000);
}
#[test]
#[feature("safe_dispatcher")]
fn bad_verifier_and_missing_seal() {
    let t = setup();
    t.vault.fund_day(9, 2, 100000000);
    lock(t);
    let out = result(100000000, 0);
    let proof = array![1].span();
    now(79200);
    assert!(t.safe.seal(out, proof).is_err());
    approve(t, out, false);
    start_mock_call(t.verifier, selector!("verify"), (1, 1));
    assert!(t.safe.seal(out, proof).is_err());
    start_mock_call(t.verifier, selector!("verify"), 0);
    assert!(t.safe.seal(out, proof).is_err());
    approve(t, out, false);
    now(82800);
    assert!(t.safe.seal(out, proof).is_err());
    now(DAY - 1);
    assert!(t.safe.catch_up(out, proof).is_err());
    now(DAY);
    approve(t, out, true);
    t.vault.catch_up(out, proof);
    assert_eq!(t.read.status().active_sequence, 1);
    assert_eq!(t.vault.custody().ledger, 100000000);
    assert_eq!(t.vault.custody().funding, 0);
    assert!(t.safe.catch_up(out, proof).is_err());
}

fn approve_hash(t: Test, hash: felt252) {
    as_user(t, 201);
    t.vault.attest(hash);
    as_user(t, 203);
    t.vault.attest(hash);
    start_mock_call(t.verifier, selector!("verify"), hash);
    as_user(t, 500);
}

// Start day five with days two through four eligible for a final score.
fn three_prior_days() -> Test {
    let t = setup();
    for offset in 1_u64..4 {
        now(offset * DAY);
        approve(t, result(0, 0), true);
        t.vault.catch_up(result(0, 0), array![1].span());
    }
    as_user(t, 102);
    t
}

fn check_decisions(statement: Span<felt252>, scores: felt252, refs: felt252) {
    let s: u256 = scores.into();
    let p: u256 = refs.into();
    assert_eq!(statement.len(), 53);
    assert_eq!(
        statement.slice(34, 4),
        array![s.low.into(), s.high.into(), p.low.into(), p.high.into()].span(),
    );
}

#[test]
#[feature("safe_dispatcher")]
fn two_decisions_settle_atomically_and_excess_retains_priority() {
    let t = three_prior_days();
    // Queue order follows finalization, even for simultaneous out-of-order days.
    t.vault.post_decision(4, 41);
    t.vault.post_decision(2, 21);
    t.vault.post_decision(3, 31);
    assert!(t.safe.post_decision(2, 22).is_err());
    as_user(t, 101);
    let deposit = t.vault.deposit(1, 100, 8);
    now(3 * DAY + 75600);
    as_user(t, 103);
    t.vault.lock_inputs(11);
    let out = result(100, 0);
    let proof = array![1].span();
    let statement = t.vault.close_statement(out, false);
    let due: felt252 = (7 * DAY).into();
    let scores = poseidon_hash_span(array!['DECISIONS', 2, 41, 21].span());
    let refs = poseidon_hash_span(array!['PENDING', 0, 4, 41, due, 2, 21, due].span());
    check_decisions(statement, scores, refs);

    // A certificate and verifier response omitting the second decision cannot
    // authorize this prefix. A correct response alone lacks the certificate.
    now(3 * DAY + 79200);
    let single: u256 = poseidon_hash_span(array!['PENDING', 0, 4, 41, due].span()).into();
    let mut forged = array![];
    forged.append_span(statement.slice(0, 34));
    forged.append_span(array![41, 0, single.low.into(), single.high.into()].span());
    forged.append_span(statement.slice(38, 15));
    approve_hash(t, poseidon_hash_span(forged.span()));
    assert!(t.safe.seal(out, proof).is_err());
    let digest = poseidon_hash_span(statement);
    start_mock_call(t.verifier, selector!("verify"), digest);
    assert!(t.safe.seal(out, proof).is_err());
    assert_eq!(t.vault.close_statement(out, false), statement);
    assert_eq!(t.read.status().latest_sequence, 3);
    assert_eq!(t.read.receipt_status(deposit), 1);
    assert_eq!(t.vault.custody().deposits, 100);
    assert_eq!(t.vault.custody().ledger, 0);

    approve_hash(t, digest);
    t.vault.seal(out, proof);
    assert!(t.safe.seal(out, proof).is_err());
    assert_eq!(t.read.receipt_status(deposit), 2);
    assert_eq!(t.vault.custody().ledger, 100);
    assert_eq!(t.read.status().next_deadline, 7 * DAY);
    now(4 * DAY);
    as_user(t, 102);
    assert!(t.safe.post_decision(4, 41).is_err());
    assert!(t.safe.post_decision(2, 21).is_err());
    t.vault.approve_correction(4, 401, 1, 99);
    t.vault.approve_correction(2, 201, 1, 99);
    assert!(t.safe.approve_correction(3, 301, 1, 99).is_err());
    t.vault.post_decision(5, 51);
    now(5 * DAY - 1);
    let next = t.vault.close_statement(out, true);
    check_decisions(
        next,
        poseidon_hash_span(array!['DECISIONS', 2, 31, 51].span()),
        poseidon_hash_span(array!['PENDING', 2, 3, 31, due, 5, 51, (8 * DAY).into()].span()),
    );
    // The third decision's original deadline still wins over a new close.
    assert!(t.safe.freeze().is_err());
    now(5 * DAY);
    approve_hash(t, poseidon_hash_span(next));
    assert!(t.safe.catch_up(out, proof).is_err());
    t.vault.freeze();
    assert!(t.safe.terminal_statement(5, 0, 91, 92).is_err());
    assert!(t.safe.terminal_statement(2, 0, 91, 92).is_err());
    let terminal = t.vault.terminal_statement(3, 0, 91, 92);
    approve_hash(t, poseidon_hash_span(terminal));
    t.vault.complete_frozen(3, 0, 91, 92, proof);
    assert!(t.safe.complete_frozen(3, 0, 91, 92, proof).is_err());
}

#[test]
#[feature("safe_dispatcher")]
fn cutoff_defers_late_decisions_and_catch_up_drains_both() {
    let t = three_prior_days();
    let out = result(0, 0);
    let proof = array![1].span();
    now(3 * DAY + 75599);
    t.vault.post_decision(4, 41);
    now(3 * DAY + 75600);
    t.vault.post_decision(2, 21);
    now(3 * DAY + 75601);
    as_user(t, 103);
    t.vault.lock_inputs(11);
    let locked = t.vault.close_statement(out, false);
    let missed = t.vault.close_statement(out, true);
    check_decisions(
        locked,
        41,
        poseidon_hash_span(array!['PENDING', 0, 4, 41, (7 * DAY + 75599).into()].span()),
    );
    approve_hash(t, poseidon_hash_span(locked));
    as_user(t, 102);
    t.vault.post_decision(3, 31);
    assert!(t.safe.post_decision(3, 32).is_err());
    assert_eq!(t.vault.close_statement(out, false), locked);
    assert_eq!(t.vault.close_statement(out, true), missed);
    now(3 * DAY + 79200);
    t.vault.seal(out, proof);
    assert_eq!(t.read.status().next_deadline, 7 * DAY + 75600);
    now(4 * DAY);
    t.vault.approve_correction(4, 401, 1, 99);
    assert!(t.safe.approve_correction(2, 201, 1, 99).is_err());
    assert!(t.safe.approve_correction(3, 301, 1, 99).is_err());
    let next = t.vault.close_statement(out, true);
    check_decisions(
        next,
        poseidon_hash_span(array!['DECISIONS', 2, 21, 31].span()),
        poseidon_hash_span(
            array!['PENDING', 1, 2, 21, (7 * DAY + 75600).into(), 3, 31, (7 * DAY + 75601).into()]
                .span(),
        ),
    );
    now(5 * DAY);
    // No lock was submitted for this missed close.
    t.vault.post_decision(5, 51);
    assert_eq!(t.vault.close_statement(out, true), next);
    assert!(t.safe.catch_up(out, proof).is_err());
    approve_hash(t, poseidon_hash_span(next));
    t.vault.catch_up(out, proof);
    assert!(t.safe.catch_up(out, proof).is_err());
    as_user(t, 102);
    t.vault.approve_correction(2, 201, 1, 99);
    t.vault.approve_correction(3, 301, 1, 99);
    assert!(t.safe.approve_correction(5, 501, 1, 99).is_err());
    check_decisions(
        t.vault.close_statement(out, false),
        51,
        poseidon_hash_span(array!['PENDING', 3, 5, 51, (9 * DAY).into()].span()),
    );
}

#[test]
#[feature("safe_dispatcher")]
fn missed_lock_keeps_the_empty_prefix_at_the_cutoff() {
    let t = three_prior_days();
    let out = result(0, 0);
    now(3 * DAY + 75600);
    let empty = t.vault.close_statement(out, true);
    t.vault.post_decision(2, 21);
    now(4 * DAY);
    assert_eq!(t.vault.close_statement(out, true), empty);
    approve_hash(t, poseidon_hash_span(empty));
    t.vault.catch_up(out, array![1].span());
    as_user(t, 102);
    assert!(t.safe.approve_correction(2, 201, 1, 99).is_err());
    check_decisions(
        t.vault.close_statement(out, false),
        21,
        poseidon_hash_span(array!['PENDING', 0, 2, 21, (7 * DAY + 75600).into()].span()),
    );
}

#[feature("safe_dispatcher")]
fn ticket_test(after: bool) {
    let t = setup();
    t.vault.deposit(1, 355000, 7);
    t.vault.fund_day(2, 2, 100000000);
    lock(t);
    let out = result(100343000, 12000);
    approve(t, out, false);
    now(82799);
    let proof = array![1].span();
    t.vault.seal(out, proof);
    let p = Payment {
        sequence: 1,
        marker: 44,
        to: address(150),
        amount: 12000,
        successor: 0,
        successor_archive: 0,
        clock: 3 * DAY,
    };
    let mut statement = domain(t, 3);
    statement.append_span(array![15, 0, 7, 0].span());
    p.serialize(ref statement);
    start_mock_call(t.verifier, selector!("verify"), poseidon_hash_span(statement.span()));
    assert!(t.safe.collect(p, proof).is_err());
    now(DAY);
    if after {
        now(4 * DAY);
        t.vault.freeze();
    }
    let mut redirected = p;
    redirected.to = address(151);
    assert!(t.safe.collect(redirected, proof).is_err());
    start_mock_call(t.token.contract_address, selector!("transfer"), false);
    assert!(t.safe.collect(p, proof).is_err());
    assert_eq!(t.vault.custody().tickets, 12000);
    start_mock_call(t.token.contract_address, selector!("transfer"), true);
    assert!(t.safe.collect(p, proof).is_err());
    assert_eq!(t.vault.custody().tickets, 12000);
    stop_mock_call(t.token.contract_address, selector!("transfer"));
    t.vault.collect(p, proof);
    if !after {
        now(4 * DAY);
        t.vault.freeze();
    }
    assert!(t.safe.collect(p, proof).is_err());
    assert_eq!(t.token.balance_of(address(150)), 12000);
    assert_eq!(t.vault.custody().ledger, 100343000);
    assert_eq!(t.vault.custody().tickets, 0);
    assert_eq!(t.token.balance_of(t.vault.contract_address), 100343000);
}
#[test]
#[feature("safe_dispatcher")]
fn same_ticket_before_or_after_freeze() {
    ticket_test(true);
    ticket_test(false);
}
#[test]
#[feature("safe_dispatcher")]
fn terminal_import_is_scoped_to_the_selected_reward_day() {
    let t = setup();
    let first = t.vault.fund_day(1, 2, 100);
    lock(t);
    let out = result(100, 0);
    approve(t, out, false);
    now(79200);
    let proof = array![1].span();
    t.vault.seal(out, proof);
    now(DAY);
    as_user(t, 101);
    assert_eq!(t.vault.fund_day(1, 2, 100), first);
    assert!(t.safe.fund_day(1, 3, 100).is_err());
    assert!(t.safe.fund_day(2, 2, 90).is_err());
    let second = t.vault.fund_day(2, 3, 90);
    as_user(t, 102);
    t.vault.post_decision(2, 51);
    now(3 * DAY);
    assert!(t.safe.catch_up(result(190, 0), proof).is_err());
    t.vault.freeze();
    t.vault.post_decision(3, 52);
    approve_hash(t, poseidon_hash_span(t.vault.terminal_statement(2, 0, 71, 77)));
    t.vault.complete_frozen(2, 0, 71, 77, proof);
    assert_eq!(t.read.receipt_status(first), 2);
    assert_eq!(t.read.receipt_status(second), 1);
    assert_eq!(t.vault.custody().funding, 90);
    assert_eq!(t.vault.custody().ledger, 100);
    assert!(t.safe.complete_frozen(2, 0, 71, 77, proof).is_err());
    approve_hash(t, poseidon_hash_span(t.vault.terminal_statement(3, 0, 81, 87)));
    t.vault.complete_frozen(3, 0, 81, 87, proof);
    assert_eq!(t.read.receipt_status(second), 2);
    assert_eq!(t.vault.custody().funding, 0);
    assert_eq!(t.vault.custody().ledger, 190);
}
#[test]
#[feature("safe_dispatcher")]
fn daily_score_never_imports_a_correction() {
    let t = setup();
    t.vault.fund_day(1, 2, 100);
    let proof = array![1].span();
    let out = result(100, 0);
    lock(t);
    approve(t, out, false);
    now(79200);
    t.vault.seal(out, proof);
    now(DAY);
    as_user(t, 102);
    t.vault.post_decision(2, 55);
    now(DAY + 75600);
    as_user(t, 103);
    t.vault.lock_inputs(12);
    approve(t, out, false);
    now(DAY + 79200);
    t.vault.seal(out, proof);
    now(2 * DAY);
    as_user(t, 101);
    assert!(t.safe.fund_correction(2, 11, 2, 444).is_err());
    as_user(t, 102);
    t.vault.approve_correction(2, 444, 11, 99);
    as_user(t, 101);
    assert!(t.safe.fund_correction(2, 12, 2, 444).is_err());
    let key = t.vault.fund_correction(2, 11, 2, 444);
    assert!(t.safe.fund_correction(3, 11, 2, 444).is_err());
    now(5 * DAY);
    t.vault.freeze();
    as_user(t, 102);
    t.vault.post_decision(4, 66);
    let ordinary = t.vault.terminal_statement(4, 0, 71, 77);
    assert_eq!(*ordinary.at(ordinary.len() - 5), 0);
    approve_hash(t, poseidon_hash_span(ordinary));
    t.vault.complete_frozen(4, 0, 71, 77, proof);
    assert_eq!(t.vault.custody().ledger, 100);
    assert_eq!(t.vault.custody().funding, 11);
    assert_eq!(t.read.receipt_status(key), 1);
    assert!(t.safe.complete_frozen(4, 0, 71, 77, proof).is_err());
    approve_hash(t, poseidon_hash_span(t.vault.terminal_statement(2, key, 81, 87)));
    t.vault.complete_frozen(2, key, 81, 87, proof);
    assert_eq!(t.read.receipt_status(key), 2);
    assert_eq!(t.vault.custody().ledger, 111);
    assert_eq!(t.vault.custody().funding, 0);
    assert!(t.safe.complete_frozen(2, key, 81, 87, proof).is_err());
}

fn domain(t: Test, kind: felt252) -> Array<felt252> {
    let vault: felt252 = t.vault.contract_address.into();
    let asset: felt252 = t.token.contract_address.into();
    let v: u256 = vault.into();
    let a: u256 = asset.into();
    array![
        'VAULT', 1, 'SN_SEPOLIA', 0, v.low.into(), v.high.into(), a.low.into(), a.high.into(), 42,
        0, 1, kind,
    ]
}

#[test]
fn close_statement_matches_all_53_public_limbs() {
    let t = setup();
    let key = t.vault.deposit(8, 355000, 9);
    let budget = t.vault.fund_day(7, 2, 100000000);
    lock(t);
    let before = poseidon_hash_span(array!['PREFIX', 0, key, 101, 355000, 1, 1, 2, 9, 0].span());
    let prefix: u256 = poseidon_hash_span(
        array!['PREFIX', before, budget, 101, 100000000, 2, 1, 2, 'REWARD', 2].span(),
    )
        .into();
    let pending: u256 = poseidon_hash_span(array!['PENDING', 0, 0, 0, 0].span()).into();
    let mut expected = domain(t, 1);
    expected
        .append_span(
            array![
                1, 2, 259200, 0, 0, 0, 31, 0, 32, 0, 33, 0, 11, 0, 0, 1, 0, 1, prefix.low.into(),
                prefix.high.into(), 355000, 100000000, 0, 0, pending.low.into(),
                pending.high.into(), 7, 0, 259200, 13, 0, 100343000, 14, 0, 15, 0, 12000, 16, 0, 17,
                0,
            ]
                .span(),
        );
    let received = t.vault.close_statement(result(100343000, 12000), false);
    assert_eq!(received.len(), 53);
    assert_eq!(received, expected.span());
}

#[test]
#[feature("safe_dispatcher")]
fn stale_authority_and_verifier_substitution() {
    let t = setup();
    let out = result(0, 0);
    let proof = array![1].span();
    lock(t);
    approve(t, out, false);
    let stale = poseidon_hash_span(t.vault.close_statement(out, false));
    let mut rotation = domain(t, 6);
    rotation.append_span(array![7, 0, 8, 0, 77].span());
    start_mock_call(t.verifier, selector!("verify"), poseidon_hash_span(rotation.span()));
    t.vault.rotate_authority(8, 77, proof);
    assert!(t.safe.rotate_authority(7, 77, proof).is_err());
    now(79200);
    start_mock_call(t.verifier, selector!("verify"), stale);
    assert!(t.safe.seal(out, proof).is_err());
    let hash = poseidon_hash_span(t.vault.close_statement(out, false));
    start_mock_call(t.verifier, selector!("verify"), hash);
    as_user(t, 201);
    t.vault.attest(hash);
    t.vault.attest(hash);
    assert!(t.safe.seal(out, proof).is_err());
    as_user(t, 202);
    t.vault.attest(hash);
    let other = declare("CheckpointReader").unwrap().contract_class();
    // Corrupt the pin in the test VM. Bytecode replacement alone does
    // not change the hash returned by the class hash syscall.
    snforge_std::store(
        t.vault.contract_address,
        selector!("verifier"),
        array![t.verifier.into(), (*other.class_hash).into()].span(),
    );
    let (_, pinned) = t.vault.dependencies();
    assert_eq!(pinned.class_hash, *other.class_hash);
    assert!(t.safe.seal(out, proof).is_err());
    assert_eq!(t.read.status().latest_sequence, 0);
}
#[test]
#[feature("safe_dispatcher")]
fn freeze_challenge_and_pause_deadlines() {
    let t = setup();
    as_user(t, 103);
    let catalog = sepolia_asset::protocol::Catalog { nodes: 1, eligible: 2, offers: 3 };
    t.vault.publish_catalog(3, catalog);
    assert!(t.safe.publish_catalog(3, catalog).is_err());
    assert!(t.safe.publish_catalog(2, catalog).is_err());
    now(72000 - 1);
    as_user(t, 101);
    t.vault.deposit(11, 50, 23);
    lock(t);
    let mut omission = domain(t, 5);
    omission.append_span(array![2, 11, 0, 88].span());
    let proof = array![1].span();
    start_mock_call(t.verifier, selector!("verify"), poseidon_hash_span(omission.span()));
    now(79199);
    assert!(t.safe.challenge(89, proof).is_err());
    t.vault.challenge(88, proof);
    assert!(t.safe.challenge(88, proof).is_err());
    let out = result(50, 0);
    approve(t, out, false);
    now(79200);
    assert!(t.safe.seal(out, proof).is_err());
    now(DAY);
    approve(t, out, true);
    assert!(t.safe.catch_up(out, proof).is_err());
    as_user(t, 104);
    t.vault.pause();
    assert_eq!(t.read.status().next_deadline, 2 * DAY + 79200 + 2 * DAY);
    now(79200 + 2 * DAY);
    t.vault.freeze();
    assert_eq!(t.read.status().mode, 3);
}
#[test]
#[feature("safe_dispatcher")]
fn token_return_shape_and_exact_deltas() {
    let t = setup();
    start_mock_call(t.token.contract_address, selector!("transfer_from"), true);
    assert!(t.safe.deposit(1, 100, 8).is_err());
    stop_mock_call(t.token.contract_address, selector!("transfer_from"));
    assert_eq!(t.vault.custody().deposits, 0);
    let key = t.vault.deposit(1, 100, 8);
    now(3 * DAY);
    t.vault.freeze();
    start_mock_call(t.token.contract_address, selector!("transfer"), false);
    assert!(t.safe.refund_uncredited(key).is_err());
    assert_eq!(t.read.receipt_status(key), 1);
    assert_eq!(t.vault.custody().deposits, 100);
    stop_mock_call(t.token.contract_address, selector!("transfer"));
    t.vault.refund_uncredited(key);
    assert_eq!(t.read.receipt_status(key), 3);
}

#[starknet::contract]
mod Callback {
    use core::poseidon::poseidon_hash_span;
    use sepolia_asset::protocol::{IVaultDispatcher, IVaultDispatcherTrait, IVerifier};
    use starknet::get_caller_address;
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl Reenter of IVerifier<ContractState> {
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            IVaultDispatcher { contract_address: get_caller_address() }.pause();
            poseidon_hash_span(statement)
        }
    }
}

#[test]
#[feature("safe_dispatcher")]
fn nested_verifier_call_fails_without_side_effects() {
    let t = setup();
    let callback = declare("Callback").unwrap().contract_class();
    let (addr, _) = callback.deploy(@array![]).unwrap();
    // Replace dependencies in test storage only. A callback from the guardian
    // would otherwise be authorized to pause the vault during verification.
    snforge_std::store(
        t.vault.contract_address,
        selector!("verifier"),
        array![addr.into(), (*callback.class_hash).into()].span(),
    );
    snforge_std::store(
        t.vault.contract_address,
        selector!("roles"),
        array![101, 102, 103, addr.into(), 201, 202, 203].span(),
    );
    let out = result(0, 0);
    lock(t);
    approve(t, out, false);
    now(79200);
    assert!(t.safe.seal(out, array![1].span()).is_err());
    assert_eq!(t.read.status().mode, 0);
    assert_eq!(t.read.status().latest_sequence, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn frozen_cash_uses_the_same_spent_set() {
    let t = setup();
    t.vault.deposit(1, 20000, 5);
    lock(t);
    let out = result(8000, 12000);
    approve(t, out, false);
    now(79200);
    let proof = array![1].span();
    t.vault.seal(out, proof);
    now(4 * DAY);
    t.vault.freeze();
    let p = Payment {
        sequence: 1,
        marker: 66,
        to: address(151),
        amount: 8000,
        successor: 0,
        successor_archive: 0,
        clock: 6 * DAY,
    };
    let mut statement = domain(t, 4);
    statement.append_span(array![13, 0, 0, 7, 0].span());
    p.serialize(ref statement);
    start_mock_call(t.verifier, selector!("verify"), poseidon_hash_span(statement.span()));
    t.vault.spend_frozen(p, proof);
    assert!(t.safe.spend_frozen(p, proof).is_err());
    let mut ticket = domain(t, 3);
    ticket.append_span(array![15, 0, 7, 0].span());
    ticket.append_span(array![1, 66, 151, 12000, 0, 0, 0, 0, 518400].span());
    let mut repeated = p;
    repeated.amount = 12000;
    start_mock_call(t.verifier, selector!("verify"), poseidon_hash_span(ticket.span()));
    assert!(t.safe.collect(repeated, proof).is_err());
    assert_eq!(t.vault.custody().ledger, 0);
    assert_eq!(t.vault.custody().tickets, 12000);
    assert_eq!(t.token.balance_of(address(151)), 8000);
}

fn after_zero_scores() -> Test {
    let t = setup();
    t.vault.fund_day(9, 2, 100);
    let proof = array![1].span();
    let out = result(100, 0);
    lock(t);
    approve(t, out, false);
    now(79200);
    t.vault.seal(out, proof);
    now(DAY);
    as_user(t, 102);
    // The sealed decision commitment stands for all zero points. The
    // verifier, not the vault, checks the hidden allocation and carry.
    let zeroes = poseidon_hash_span(array!['SCORES', 2, 0, 0, 88].span());
    t.vault.post_decision(2, zeroes);
    now(DAY + 75600);
    as_user(t, 103);
    t.vault.lock_inputs(12);
    let mut settled = out;
    settled.next_root = 21;
    approve(t, settled, false);
    now(DAY + 79200);
    t.vault.seal(settled, proof);
    assert_eq!(t.vault.custody().funding, 0);
    assert_eq!(t.vault.custody().ledger, 100);
    t
}
#[test]
#[feature("safe_dispatcher")]
fn frozen_unsealed_opening_can_complete_a_carry_only_day() {
    let t = after_zero_scores();
    now(5 * DAY);
    t.vault.freeze();
    as_user(t, 102);
    assert!(t.safe.post_decision(5, 9).is_err());
    t.vault.post_decision(4, 9);
    assert!(t.safe.post_decision(4, 10).is_err());
    let ordinary = t.vault.terminal_statement(4, 0, 71, 77);
    assert_eq!(*ordinary.at(ordinary.len() - 5), 0);
    approve_hash(t, poseidon_hash_span(ordinary));
    let proof = array![1].span();
    t.vault.complete_frozen(4, 0, 71, 77, proof);
    assert!(t.safe.complete_frozen(4, 0, 71, 77, proof).is_err());
    assert_eq!(t.vault.custody().ledger, 100);
    assert_eq!(t.vault.custody().funding, 0);
    assert_eq!(t.read.status().latest_sequence, 2);
}

#[test]
#[feature("safe_dispatcher")]
fn carry_only_day_accepts_one_final_score_after_an_all_zero_settlement() {
    let t = after_zero_scores();
    let proof = array![1].span();
    let out = result(100, 0);
    now(2 * DAY + 75600);
    as_user(t, 103);
    t.vault.lock_inputs(13);
    let mut carried = out;
    carried.next_root = 22;
    approve(t, carried, false);
    now(2 * DAY + 79200);
    t.vault.seal(carried, proof);
    as_user(t, 102);
    assert!(t.safe.post_decision(4, 9).is_err());
    now(3 * DAY);
    assert!(t.safe.post_decision(1, 9).is_err());
    t.vault.post_decision(4, 9);
    assert!(t.safe.post_decision(4, 10).is_err());
    now(3 * DAY + 75600);
    as_user(t, 103);
    t.vault.lock_inputs(14);
    let mut awarded = out;
    awarded.next_root = 23;
    let vector = t.vault.close_statement(awarded, false);
    assert_eq!(*vector.at(33), 0);
    assert_eq!(*vector.at(34), 9);
    approve(t, awarded, false);
    now(3 * DAY + 79200);
    t.vault.seal(awarded, proof);
    assert_eq!(t.vault.custody().ledger, 100);
    assert_eq!(t.vault.custody().funding, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn lock_must_leave_at_least_half_an_hour_to_challenge() {
    let t = setup();
    as_user(t, 103);
    now(77400);
    assert!(t.safe.lock_inputs(12).is_err());
    now(79199);
    assert!(t.safe.lock_inputs(12).is_err());
    let other = setup();
    as_user(other, 103);
    now(77399);
    other.vault.lock_inputs(12);
    now(79200);
    assert!(other.safe.challenge(1, array![1].span()).is_err());
}

fn frozen_spend_hash(t: Test, payment: Payment) -> felt252 {
    let mut statement = domain(t, 4);
    statement.append_span(array![13, 0, 0, 7, 0].span());
    payment.serialize(ref statement);
    poseidon_hash_span(statement.span())
}

#[test]
#[feature("safe_dispatcher")]
fn partial_spend_waits_for_the_exact_successor_archive() {
    let t = setup();
    t.vault.deposit(1, 8000, 5);
    lock(t);
    let out = result(8000, 0);
    approve(t, out, false);
    now(79200);
    let proof = array![1].span();
    t.vault.seal(out, proof);
    now(4 * DAY);
    t.vault.freeze();
    let p = Payment {
        sequence: 1,
        marker: 77,
        to: address(151),
        amount: 3000,
        successor: 53,
        successor_archive: 54,
        clock: 6 * DAY,
    };
    let mut missing = p;
    missing.successor_archive = 0;
    approve_hash(t, frozen_spend_hash(t, missing));
    assert!(t.safe.spend_frozen(missing, proof).is_err());
    let mut stray = p;
    stray.successor = 0;
    approve_hash(t, frozen_spend_hash(t, stray));
    assert!(t.safe.spend_frozen(stray, proof).is_err());

    let digest = frozen_spend_hash(t, p);
    start_mock_call(t.verifier, selector!("verify"), digest);
    assert!(t.safe.spend_frozen(p, proof).is_err());
    as_user(t, 201);
    t.vault.attest(digest);
    t.vault.attest(digest);
    as_user(t, 202);
    let mut other = p;
    other.successor_archive = 55;
    t.vault.attest(frozen_spend_hash(t, other));
    assert!(t.safe.spend_frozen(p, proof).is_err());
    assert_eq!(t.vault.custody().ledger, 8000);
    assert_eq!(t.token.balance_of(address(151)), 0);
    t.vault.attest(digest);
    as_user(t, 500);
    t.vault.spend_frozen(p, proof);
    assert_eq!(t.vault.custody().ledger, 5000);
    assert_eq!(t.token.balance_of(address(151)), 3000);
    assert!(t.safe.spend_frozen(p, proof).is_err());
}
