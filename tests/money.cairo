//! Deposits, funding, decisions, pauses and the token itself.
use sepolia_asset::hashing::MODULUS;
use sepolia_asset::protocol::{
    CORRECTION, CREDITED, Close, FROZEN, IVaultDispatcherTrait, IVaultSafeDispatcherTrait, MISSED,
    NORMAL, ORDINARY, PAUSED, REFUNDED, RETURNED, SEAL,
};
use sepolia_asset::settings::DAILY;
use snforge_std::{start_mock_call, stop_mock_call};
use crate::support::{
    ANYONE, CATALOG, FIRST_DAY, FUNDER, GUARDIAN, ISSUER, IStandInAssetDispatcherTrait, OPERATORS,
    PAYER, Steps, T, account, clocks, keys, setup, small, subject,
};

#[feature("safe_dispatcher")]
fn try_deposit(t: T, amount: u64, target: u256) -> Result<u64, Array<felt252>> {
    t.by(PAYER).safe.deposit(amount, target)
}
#[feature("safe_dispatcher")]
fn try_refund(t: T, number: u64) -> Result<(), Array<felt252>> {
    t.by(ANYONE).safe.refund(number)
}
#[feature("safe_dispatcher")]
fn try_fund(t: T, who: felt252, day: u32, amount: u64) -> Result<(), Array<felt252>> {
    t.by(who).safe.fund_day(FIRST_DAY + day, amount)
}

#[test]
fn deposits_and_funding_are_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    let was = t.print();
    t.refused(was, try_deposit(t, 99_999, 77), 'amount');
    t.refused(was, try_deposit(t, 100_000, 0), 'target');
    t.refused(was, try_deposit(t, 100_000, MODULUS), 'target');
    t.refused(was, try_fund(t, PAYER, 0, 5), 'role');
    t.refused(was, try_fund(t, FUNDER, 1, 5), 'funding');
    t.refused(was, try_fund(t, FUNDER, 0, 0), 'funding');
    for _ in 0_u8..3 {
        t.deposit(100_000);
    }
    t.fund(5);
    t.fund(6);
    assert_eq!(t.books().funding, 11);
    let was = t.print();
    t.refused(was, try_deposit(t, 100_000, 77), 'deposits full');
    t.refused(was, try_refund(t, 0), 'refund');
    t.refused(was, try_refund(t, 3), 'deposit');
    t.miss(0);
    t.deposit(100_000);
}

#[test]
fn a_returned_deposit_goes_back_to_its_payer_once() {
    let t = setup(small(DAILY));
    let start = t.balance(PAYER);
    t.deposit(100_000);
    t.deposit(200_000);
    t.at(1, 0);
    let plan = t.plan(0, 0);
    t.close(MISSED, Close { returned: 2, next_total: 100_000, ..plan });
    assert_eq!(t.vault.deposit_record(1).state, RETURNED);
    let was = t.print();
    t.refused(was, try_refund(t, 0), 'refund');
    // Anyone may ask. The money still goes to the payer.
    t.by(ANYONE).vault.refund(1);
    assert_eq!(t.balance(PAYER), start - 100_000);
    assert_eq!((t.books().returned, t.vault.deposit_record(1).state), (0, REFUNDED));
    let was = t.print();
    t.refused(was, try_refund(t, 1), 'refund');
}

#[test]
fn a_freeze_returns_waiting_deposits_and_unused_funding() {
    for settings in clocks() {
        let grace = settings.clock.grace;
        let t = setup(settings);
        let start = t.balance(PAYER);
        let funds = t.balance(FUNDER);
        t.deposit(100_000);
        t.fund(7);
        let was = t.print();
        t.refused(was, try_refund_funding(t), 'refund');
        t.freeze();
        assert_eq!(t.vault.status().mode, FROZEN);
        t.by(ANYONE).vault.refund(0);
        assert_eq!(t.balance(PAYER), start);
        let was = t.print();
        t.refused(was, try_refund(t, 0), 'refund');
        // The funding waits for a decision until the final cutoff.
        t.at(1, 2 * grace - 1);
        t.refused(was, try_refund_funding(t), 'refund');
        t.at(1, 2 * grace);
        t.by(ANYONE).vault.refund_funding();
        assert_eq!((t.balance(FUNDER), t.held()), (funds, 0));
        let was = t.print();
        t.refused(was, try_refund_funding(t), 'refund');
    }
}
#[feature("safe_dispatcher")]
fn try_refund_funding(t: T) -> Result<(), Array<felt252>> {
    t.by(ANYONE).safe.refund_funding()
}

#[feature("safe_dispatcher")]
fn try_post(t: T, who: felt252, day: u32, score_root: u256) -> Result<u32, Array<felt252>> {
    t.by(who).safe.post_decision(FIRST_DAY + day, score_root)
}

#[test]
#[feature("safe_dispatcher")]
fn a_decision_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    for day in 0_u32..3 {
        t.miss(day);
    }
    t.confirm(0, ORDINARY, 0, 555);
    let was = t.print();
    t.refused(was, try_post(t, FUNDER, 0, 555), 'role');
    t.refused(was, t.by(ISSUER).safe.confirm_decision(FIRST_DAY, 0, 0, 5), 'role');
    // Confirmed by nobody, by one operator, and for another day, type or amount.
    t.refused(was, try_post(t, ISSUER, 0, 556), 'operators');
    t.by(OPERATORS).vault.confirm_decision(FIRST_DAY, 0, 0, 556);
    t.confirm(1, ORDINARY, 0, 556);
    t.confirm(0, CORRECTION, 0, 556);
    t.confirm(0, ORDINARY, 1, 556);
    t.refused(was, try_post(t, ISSUER, 0, 556), 'operators');
    for root in array![0, MODULUS] {
        t.confirm(0, ORDINARY, 0, root);
        t.refused(was, try_post(t, ISSUER, 0, root), 'score root');
    }
    // The open day, and one before the vault existed.
    t.confirm(3, ORDINARY, 0, 555);
    t.refused(was, try_post(t, ISSUER, 3, 555), 'decision day');
    t.by(OPERATORS).vault.confirm_decision(FIRST_DAY - 1, 0, 0, 555);
    t.by(OPERATORS + 1).vault.confirm_decision(FIRST_DAY - 1, 0, 0, 555);
    t.refused(was, t.by(ISSUER).safe.post_decision(FIRST_DAY - 1, 555), 'decision day');
    t.decide(0, 555);
    t.confirm(0, ORDINARY, 0, 557);
    let was = t.print();
    t.refused(was, try_post(t, ISSUER, 0, 557), 'decided');
    t.decide(1, 555);
    t.confirm(2, ORDINARY, 0, 555);
    let was = t.print();
    t.refused(was, try_post(t, ISSUER, 2, 555), 'decision queue');
    t.at(4, 0).close(MISSED, t.plan(1, 0));
    t.decide(2, 555);
}

/// A sealed day can only be decided once it has ended.
#[test]
fn a_decision_waits_for_the_end_of_its_day() {
    let t = setup(small(DAILY));
    t.seal(0, 0);
    t.confirm(0, ORDINARY, 0, 555);
    t.at(0, DAILY.day - 1);
    let was = t.print();
    t.refused(was, try_post(t, ISSUER, 0, 555), 'decision day');
    t.at(1, 0).decide(0, 555);
}

#[test]
fn an_unsettled_decision_leads_to_a_freeze() {
    for settings in clocks() {
        let clock = settings.clock;
        let t = setup(settings);
        t.miss(0);
        t.at(1, 5).decide(0, 555);
        let deadline = t.time(1, 5 + clock.grace);
        assert_eq!(t.vault.status().deadline, deadline);
        // Closes without the decision do not move its deadline.
        t.miss(1);
        assert_eq!(t.vault.status().deadline, deadline);
        t.at(1, 4 + clock.grace);
        let was = t.print();
        t.refused(was, try_freeze(t), 'not due');
        t.at(1, 5 + clock.grace);
        let was = t.print();
        t.refused(was, t.try_close(MISSED, t.plan(1, 0)), 'freeze due');
        t.by(ANYONE).vault.freeze();
    }
}
#[feature("safe_dispatcher")]
fn try_freeze(t: T) -> Result<(), Array<felt252>> {
    t.by(ANYONE).safe.freeze()
}

#[feature("safe_dispatcher")]
fn try_swap(t: T, who: felt252, number: u32, score_root: u256) -> Result<(), Array<felt252>> {
    t.by(who).safe.replace_decision(number, score_root)
}
#[test]
fn a_waiting_decision_can_be_replaced_until_its_lock() {
    for settings in clocks() {
        let lock = settings.clock.lock;
        let t = setup(settings);
        t.miss(0);
        t.at(1, 5).decide(0, 555);
        t.confirm(0, ORDINARY, 0, 556);
        let was = t.print();
        t.refused(was, try_swap(t, FUNDER, 0, 556), 'role');
        t.refused(was, try_swap(t, ISSUER, 1, 556), 'decision');
        t.refused(was, try_swap(t, ISSUER, 0, 557), 'operators');
        let deadline = t.vault.status().deadline;
        t.at(1, lock - 1).by(ISSUER).vault.replace_decision(0, 556);
        assert_eq!(t.vault.decision(0).score_root, 556);
        assert_eq!(t.vault.status().deadline, deadline);
        // From the lock on, the pending close may use it, whether or not a lock is posted.
        t.confirm(0, ORDINARY, 0, 557);
        t.at(1, lock);
        let was = t.print();
        t.refused(was, try_swap(t, ISSUER, 0, 557), 'decision locked');
        t.miss(1);
        t.by(ISSUER).vault.replace_decision(0, 557);
        t.seal(2, 1);
        let was = t.print();
        t.refused(was, try_swap(t, ISSUER, 0, 556), 'settled');
        // One that arrived after the lock is not part of the pending close.
        t.at(3, 0).seal(3, 0);
        t.decide(1, 555);
    }
}

#[feature("safe_dispatcher")]
fn try_correct(t: T, who: felt252, day: u32, amount: u64) -> Result<u32, Array<felt252>> {
    t.by(who).safe.fund_correction(FIRST_DAY + day, amount, 600)
}
fn approve(t: T, day: u32, amount: u64) {
    t.confirm(day, CORRECTION, amount, 600);
    t.by(ISSUER).vault.approve_correction(FIRST_DAY + day, amount, 600);
}
#[test]
#[feature("safe_dispatcher")]
fn a_correction_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.miss(0);
    t.decide(0, 555);
    approve(t, 0, 50);
    let was = t.print();
    // The ordinary decision is posted but not settled.
    t.refused(was, try_correct(t, FUNDER, 0, 50), 'day not settled');
    t.seal(1, 1);
    t.at(2, 0);
    approve(t, 1, 50);
    t.confirm(0, CORRECTION, 51, 600);
    let was = t.print();
    // A closed day without any decision.
    t.refused(was, try_correct(t, FUNDER, 1, 50), 'day not settled');
    t.refused(was, try_correct(t, PAYER, 0, 50), 'role');
    // Confirmed by the operators, but not approved by the issuer.
    t.refused(was, try_correct(t, FUNDER, 0, 51), 'not approved');
    let approved = t.by(FUNDER).safe.approve_correction(FIRST_DAY, 51, 600);
    t.refused(was, approved, 'role');
    t.refused(was, t.by(ISSUER).safe.approve_correction(FIRST_DAY, 0, 600), 'amount');
    // Approved by the issuer, but not confirmed.
    t.by(ISSUER).vault.approve_correction(FIRST_DAY, 52, 600);
    t.refused(was, try_correct(t, FUNDER, 0, 52), 'operators');
    t.at(2, DAILY.admission_end);
    t.refused(was, try_correct(t, FUNDER, 0, 50), 'intake');
    t.at(2, DAILY.admission_end - 1);
    assert_eq!(try_correct(t, FUNDER, 0, 50).unwrap(), 1);
    assert_eq!(t.books().corrections, 50);
    // One approval pays for one correction.
    let was = t.print();
    t.refused(was, try_correct(t, FUNDER, 0, 50), 'not approved');
    let total = t.books().total;
    t.seal(2, 1);
    assert_eq!((t.books().corrections, t.books().total), (0, total + 50));
    approve(t, 0, 50);
    t.freeze();
    let was = t.print();
    t.refused(was, try_correct(t, FUNDER, 0, 50), 'frozen');
}

#[test]
#[feature("safe_dispatcher")]
fn a_pause_stops_new_money_and_locks_but_no_deadline_and_no_exit() {
    let t = setup(small(DAILY));
    t.funded_members(2);
    let deadline = t.vault.status().deadline;
    let was = t.print();
    t.refused(was, t.by(ISSUER).safe.pause(), 'role');
    t.by(GUARDIAN).vault.pause();
    assert_eq!((t.vault.status().mode, t.vault.status().deadline), (PAUSED, deadline));
    let was = t.print();
    t.refused(was, try_deposit(t, 100_000, 77), 'paused');
    t.refused(was, try_fund(t, FUNDER, 1, 5), 'paused');
    let proof = t.enrol_proof(2);
    t.refused(was, t.by(CATALOG).safe.enrol(subject(2), keys(2, 1), proof), 'paused');
    t.refused(was, t.by(ISSUER).safe.resume(), 'role');
    t.change(0, 2);
    t.exit(t.request(1, t.time(1, 0)));
    t.exit(t.leave(2, 500, 1_000, t.time(1, 0)));
    t.at(1, DAILY.lock).hold(1, 9);
    let was = t.print();
    t.refused(was, t.by(CATALOG).safe.lock(9), 'paused');
    // Days still close, with the queued work, and tickets are still paid.
    t.at(2, 0).close(MISSED, t.plan(0, 600));
    assert!(!t.vault.forced_exit(1).waiting && !t.vault.member(0).queued);
    t.collect(501, 600);
    t.by(GUARDIAN).vault.resume();
    assert_eq!(t.vault.status().mode, NORMAL);
    t.deposit(100_000);
    t.seal(2, 0);
    // A day locked before a pause can still be sealed.
    t.lock(3, 9);
    t.by(GUARDIAN).vault.pause();
    t.at(3, DAILY.challenge_end).close(SEAL, t.plan(0, 0));
    t.freeze();
}

/// Only the one-word answer `true` with exact balance changes counts as a transfer.
#[test]
#[feature("safe_dispatcher")]
fn false_malformed_and_inexact_transfers_are_refused() {
    let t = setup(small(DAILY));
    let token = t.token.contract_address;
    let was = t.print();
    let entry = selector!("transfer_from");
    start_mock_call(token, entry, false);
    t.refused(was, try_deposit(t, 100_000, 77), 'token return');
    start_mock_call(token, entry, ());
    t.refused(was, try_deposit(t, 100_000, 77), 'token return');
    start_mock_call(token, entry, (true, true));
    t.refused(was, try_deposit(t, 100_000, 77), 'token return');
    start_mock_call(token, entry, 2);
    t.refused(was, try_deposit(t, 100_000, 77), 'token return');
    // It says true, but moves nothing.
    start_mock_call(token, entry, true);
    t.refused(was, try_deposit(t, 100_000, 77), 'token delta');
    t.refused(was, try_fund(t, FUNDER, 0, 5), 'token delta');
    stop_mock_call(token, entry);
    t.token.misbehave(1);
    t.refused(was, try_deposit(t, 100_000, 77), 'token delta');
    t.token.misbehave(2);
    t.refused(was, try_deposit(t, 100_000, 77), 'ReentrancyGuard: reentrant call');
    t.token.misbehave(0);
    t.deposit(1_000_000);
    t.members(1);
    t.at(2, 0).close(MISSED, t.plan(0, 600));

    // The same for money that leaves, on every path that pays.
    let was = t.print();
    let entry = selector!("transfer");
    let exit = t.leave(2, 500, 1_000, t.time(2, 0));
    start_mock_call(token, entry, false);
    t.refused(was, t.try_collect(501, 600), 'token return');
    t.refused(was, t.try_exit(exit), 'token return');
    start_mock_call(token, entry, (true, true));
    t.refused(was, t.try_collect(501, 600), 'token return');
    start_mock_call(token, entry, true);
    t.refused(was, t.try_collect(501, 600), 'token delta');
    t.refused(was, t.try_exit(exit), 'token delta');
    stop_mock_call(token, entry);
    t.token.misbehave(1);
    t.refused(was, t.try_collect(501, 600), 'token delta');
    t.token.misbehave(2);
    t.refused(was, t.try_collect(501, 600), 'ReentrancyGuard: reentrant call');
    t.refused(was, t.try_exit(exit), 'ReentrancyGuard: reentrant call');
    t.token.misbehave(0);
    assert!(!t.vault.is_spent(500) && !t.vault.is_spent(501));
    t.collect(501, 600);
    t.exit(exit);
}

/// With less money than it owes, the vault pays nobody and takes nothing.
#[test]
fn a_deficit_stops_every_payment_and_deposit() {
    let t = setup(small(DAILY));
    t.deposit(1_000_000);
    t.deposit(200_000);
    t.at(1, 0);
    let plan = t.plan(0, 600);
    t.close(MISSED, Close { returned: 2, next_total: 999_400, ..plan });
    t.token.burn(t.vault.contract_address, 1);
    let was = t.print();
    t.refused(was, try_deposit(t, 100_000, 77), 'deficit');
    t.refused(was, try_fund(t, FUNDER, 1, 5), 'deficit');
    t.refused(was, try_refund(t, 1), 'deficit');
    t.refused(was, t.try_collect(501, 600), 'deficit');
    t.refused(was, t.try_exit(t.leave(2, 500, 1, t.time(1, 0))), 'deficit');
    // A gift makes it whole again. More than that is surplus, which nobody can claim.
    t.token.mint(t.vault.contract_address, 4);
    assert_eq!(t.vault.custody().surplus, 3);
    t.by(ANYONE).vault.refund(1);
    assert_eq!(t.vault.deposit_record(0).state, CREDITED);
}

/// Paid money still counts in the total, so the limit covers it too.
#[test]
#[feature("safe_dispatcher")]
fn money_that_would_take_the_total_past_64_bits_is_refused() {
    let t = setup(small(DAILY));
    for payer in array![PAYER, FUNDER] {
        t.token.mint(account(payer), 0x10000000000000000);
    }
    t.deposit(1_000_000);
    t.miss(0);
    t.decide(0, 555);
    t.lock(1, 9);
    t.at(1, DAILY.challenge_end).close(SEAL, t.plan(1, 300));
    t.at(2, 0);
    t.collect(501, 300);
    t.exit(t.leave(2, 500, 1_000, t.time(2, 0)));
    approve(t, 0, 50);
    approve(t, 0, 49);
    let books = t.books();
    assert!(books.paid_out == 1_000 && books.tickets == 0);
    let left = 0xffffffffffffffff - books.total;
    // Leaves room for 49 units.
    t.deposit(left - 1_049);
    t.fund(1_000);
    let was = t.print();
    t.refused(was, try_deposit(t, 1_000_000, 77), 'total limit');
    t.refused(was, try_fund(t, FUNDER, 2, 50), 'total limit');
    t.refused(was, try_correct(t, FUNDER, 0, 50), 'total limit');
    try_correct(t, FUNDER, 0, 49).unwrap();
    let was = t.print();
    t.refused(was, try_fund(t, FUNDER, 2, 1), 'total limit');
    // The largest total still closes.
    t.seal(2, 1);
    assert_eq!(t.books().total, 0xffffffffffffffff);
}
