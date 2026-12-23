//! The daily close, its lock and its challenge.
use sepolia_asset::hashing::{MODULUS, chain, pack};
use sepolia_asset::protocol::{
    CHALLENGE, CREDITED, Close, DayInputs, Exit, FREEZE_DUE, IVaultDispatcherTrait,
    IVaultSafeDispatcherTrait, MISSED, NORMAL, RETURNED, SEAL,
};
use sepolia_asset::settings::{DAILY, Settings};
use crate::support::{
    ANYONE, CATALOG, EXTRA_INPUT, FIRST_DAY, FUNDER, ISSUER, IStandInAssetDispatcherTrait, NO_INPUT,
    OPERATORS, PAYEE, REENTER, REJECT, REPLICAS, Steps, T, act, clocks, key_leaf, keys, promise_key,
    proof, refused, root_with, setup, small, subject,
};

fn vacant(node: u64) -> u256 {
    let fields = array![
        (node, 8), (0, 8), (0, 32), (0, 8), (0, 16), (2000, 16), (800, 16), (0, 32), (0, 8),
    ];
    chain('ENTRY', array![pack(fields.span())].span())
}

/// Every word of a full close, built here from the specification.
#[test]
#[feature("safe_dispatcher")]
fn a_busy_day_proves_exactly_these_words() {
    let t = setup(Settings { note_depth: 4, ..small(DAILY) });
    t.funded_members(2);
    // Day 1: three deposits, funding, an enrolment, a key change, a forced exit, a decision for
    // the first day and one marker that is already spent.
    let first = t.deposit(100_000);
    t.deposit(200_000);
    t.deposit(300_000);
    t.fund(5_000);
    t.exit(t.leave(2, 500, 1_000, t.time(1, 0)));
    t.change(1, 2);
    t.enrol(2);
    t.exit(t.request(0, t.time(1, 0)));
    assert_eq!(t.decide(0, 555), 0);
    t.lock(1, 9);
    t.at(1, DAILY.challenge_end);

    let markers = array![500, 501].span();
    let next_total = 1_000_000 + 400_000 + 5_000 - 700;
    let close = Close {
        next_ledger_root: 61,
        next_total,
        batch_root: 62,
        snapshot_root: 63,
        bulletin_root: 64,
        tickets_issued: 700,
        returned: 2,
        decisions: 1,
        markers,
    };
    let first_batch = chain('BATCH', array![1_000_101].span());
    let numbers = array![(2, 64), (20001, 32), (700, 64), (2, 16), (1, 8)];
    let totals = array![(1_000_000, 64), (5_000, 64), (next_total, 64)];
    let amounts = array![(100_000, 64), (200_000, 64), (300_000, 64)];
    let decision = array![(1, 32), (20000, 32), (0, 8), (0, 64)];
    let (two, one) = (keys(2, 1).view, keys(1, 2).view);
    let refresh = array![
        pack(array![(3, 8), (2, 8)].span()), subject(2), two.x, two.y, subject(1), one.x, one.y,
    ];
    let words = array![
        pack(numbers.span()), pack(totals.span()), 1_000_100,
        root_with(array![vacant(0), vacant(1)].span(), 1),
        root_with(array![key_leaf(0, 1), key_leaf(1, 2), key_leaf(2, 1)].span(), 2), 9,
        root_with(array![first_batch].span(), 4), 61, 62, 63, 64,
        chain('DEPOSITS', array![pack(amounts.span()), 77, 77, 77].span()),
        chain('REFRESH', refresh.span()), chain('FORCED', array![1, PAYEE.into()].span()),
        chain('DECISIONS', array![pack(decision.span()), 1_000_102, 555, 0, 0, 0].span()),
        chain('MARKERS', markers),
    ];
    let statement = t.statement(SEAL, words.span());
    assert_eq!(t.vault.close_statement(SEAL, close), statement);
    t.agree(statement);
    // The same words under the other kind are another statement.
    let was = t.print();
    let other = proof(t.statement(MISSED, words.span()));
    t.refused(was, t.safe.seal(close, other), 'proof mismatch');
    t.vault.seal(close, proof(statement));

    let status = t.vault.status();
    assert_eq!((status.day, status.sequence, status.ledger_root), (20002, 2, 61));
    assert_eq!(status.effective_at, t.time(2, 0));
    assert_eq!((status.inbox_root, status.mode), (0, NORMAL));
    let books = t.books();
    assert_eq!((books.waiting, books.returned, books.funding), (0, 200_000, 0));
    assert_eq!((books.total, books.paid_out, books.tickets), (next_total, 1_000, 700));
    assert_eq!(t.vault.deposit_record(first).state, CREDITED);
    assert_eq!(t.vault.deposit_record(first + 1).state, RETURNED);
    assert_eq!(t.vault.deposit_record(first + 2).state, CREDITED);
    assert!(t.vault.is_spent(500) && t.vault.is_spent(501));
    assert!(t.vault.member(2).active && !t.vault.member(1).queued);
    assert!(!t.vault.forced_exit(0).waiting);
    assert!(t.vault.decision(0).settled);
    assert_eq!(t.vault.snapshot_root(FIRST_DAY + 1), 63);
    assert_eq!(t.vault.checkpoint(1).ledger_root, 1_000_100);
    assert_eq!(t.vault.checkpoint(2).bulletin_root, 64);
    let leaves = array![first_batch, chain('BATCH', array![62].span())];
    assert_eq!(t.vault.note_tree(), (root_with(leaves.span(), 4), 2));
}

/// Day 1 is locked and can be sealed, with one deposit, one decision and one paid exit.
fn sealable() -> (T, Close) {
    let t = setup(small(DAILY));
    t.funded_members(1);
    t.deposit(100_000);
    t.exit(t.leave(2, 500, 1_000, t.time(1, 0)));
    t.decide(0, 555);
    t.lock(1, 9);
    t.at(1, DAILY.challenge_end);
    (t, t.plan(1, 0))
}

#[test]
fn a_close_is_refused_for_each_broken_rule() {
    let (t, good) = sealable();
    let was = t.print();
    let all = good.next_total;
    let mut cases = array![
        (Close { next_total: all + 1, ..good }, 'total'),
        (Close { next_total: all - 1, ..good }, 'total'),
        (Close { tickets_issued: 1, ..good }, 'total'),
        // A returned deposit is not credited.
        (Close { returned: 1, ..good }, 'total'),
        (Close { returned: 2, ..good }, 'returned mask'),
        // All the money becomes tickets, but some was already paid out.
        (Close { next_total: 0, tickets_issued: all, ..good }, 'paid out'),
        (Close { markers: array![7].span(), ..good }, 'markers'),
        (Close { markers: array![7, 8, 9].span(), ..good }, 'markers'),
        (Close { markers: array![7, 0].span(), ..good }, 'marker'),
        (Close { markers: array![7, MODULUS].span(), ..good }, 'field'),
        (Close { decisions: 2, ..good }, 'decision'),
        (Close { decisions: 3, ..good }, 'decisions'),
        (Close { next_ledger_root: 0, ..good }, 'empty root'),
        (Close { batch_root: 0, ..good }, 'empty root'),
        (Close { snapshot_root: 0, ..good }, 'empty root'),
        (Close { bulletin_root: 0, ..good }, 'empty root'),
        (Close { next_ledger_root: MODULUS, ..good }, 'field'),
        (Close { batch_root: MODULUS, ..good }, 'field'),
        (Close { snapshot_root: MODULUS, ..good }, 'field'),
        (Close { bulletin_root: MODULUS, ..good }, 'field'),
    ];
    while let Some((close, reason)) = cases.pop_front() {
        t.refused(was, t.try_close(SEAL, close), reason);
    }
    t.close(SEAL, good);
}

#[test]
#[feature("safe_dispatcher")]
fn a_close_needs_two_replicas_and_a_valid_proof() {
    let (t, good) = sealable();
    let was = t.print();
    let statement = t.vault.close_statement(SEAL, good);
    let valid = proof(statement);
    t.refused(was, t.safe.seal(good, valid), 'replicas');
    t.by(REPLICAS + 2).vault.attest(statement);
    t.refused(was, t.safe.seal(good, valid), 'replicas');
    // The same replica twice is still one.
    t.vault.attest(statement);
    t.refused(was, t.safe.seal(good, valid), 'replicas');
    t.refused(was, t.by(ANYONE).safe.attest(statement), 'role');
    t.refused(was, t.by(OPERATORS).safe.attest(statement), 'role');
    t.by(REPLICAS).vault.attest(statement);
    t.by(ANYONE);
    t.refused(was, t.safe.seal(good, proof(statement + 1)), 'proof mismatch');
    t.refused(was, t.safe.seal(good, act(REJECT, statement)), 'proof');
    t.refused(was, t.safe.seal(good, act(EXTRA_INPUT, statement)), 'proof mismatch');
    t.refused(was, t.safe.seal(good, act(NO_INPUT, statement)), 'proof mismatch');
    t.refused(was, t.safe.seal(good, act(REENTER, statement)), 'ReentrancyGuard: reentrant call');
    t.vault.seal(good, valid);
    // The day is closed, so the same call finds the next one.
    let was = t.print();
    t.refused(was, t.safe.seal(good, valid), 'day not started');
    t.at(2, DAILY.challenge_end);
    let was = t.print();
    t.refused(was, t.safe.seal(good, valid), 'inbox');
    t.at(3, 0);
    t.refused(was, t.safe.close_missed(Close { decisions: 0, ..good }, valid), 'replicas');
}

#[test]
#[feature("safe_dispatcher")]
fn a_seal_needs_a_lock_that_nobody_cancelled() {
    let t = setup(small(DAILY));
    t.at(0, DAILY.challenge_end);
    let was = t.print();
    t.refused(was, t.try_close(SEAL, t.plan(0, 0)), 'inbox');
    let t = setup(small(DAILY));
    t.lock(0, 9);
    t.by(ANYONE).vault.challenge(challenge(t, 0, 9));
    t.at(0, DAILY.challenge_end);
    let was = t.print();
    t.refused(was, t.try_close(SEAL, t.plan(0, 0)), 'inbox');
    // The day still closes as a missed day.
    t.miss(0);
}

#[test]
fn seal_window_to_the_second() {
    for settings in clocks() {
        let t = setup(settings);
        t.lock(0, 9);
        let close = t.plan(0, 0);
        let was = t.print();
        t.at(0, settings.clock.challenge_end - 1);
        t.refused(was, t.try_close(SEAL, close), 'seal window');
        t.at(0, settings.clock.seal_end);
        t.refused(was, t.try_close(SEAL, close), 'seal window');
        t.at(0, settings.clock.seal_end - 1).close(SEAL, close);
        t.lock(1, 9);
        t.at(1, settings.clock.challenge_end).close(SEAL, t.plan(0, 0));
    }
}

#[test]
fn a_missed_day_closes_only_after_it_ends_and_before_a_freeze_is_due() {
    for settings in clocks() {
        let clock = settings.clock;
        let t = setup(settings);
        let close = t.plan(0, 0);
        let was = t.print();
        t.at(0, clock.day - 1);
        t.refused(was, t.try_close(MISSED, close), 'day not over');
        t.at(1, 0).close(MISSED, close);
        // One second too late, then the last possible second.
        let close = t.plan(0, 0);
        t.at(2, clock.grace);
        assert_eq!(t.vault.status().mode, FREEZE_DUE);
        let was = t.print();
        t.refused(was, t.try_close(MISSED, close), 'freeze due');
        t.at(2, clock.grace - 1);
        let was = t.print();
        t.refused(was, try_freeze(t), 'not due');
        t.close(MISSED, close);
        t.at(3, clock.grace).vault.freeze();
        let was = t.print();
        t.refused(was, t.try_close(MISSED, t.plan(0, 0)), 'frozen');
        t.refused(was, try_freeze(t), 'frozen');
    }
}
#[feature("safe_dispatcher")]
fn try_freeze(t: T) -> Result<(), Array<felt252>> {
    t.by(ANYONE).safe.freeze()
}

/// A late close of one day leaves the next day's clock alone.
#[test]
fn late_closes_run_in_order_and_move_no_deadline() {
    let t = setup(small(DAILY));
    assert_eq!(t.vault.status().deadline, t.time(1, DAILY.grace));
    t.at(2, 500).close(MISSED, t.plan(0, 0));
    assert_eq!(t.vault.status().deadline, t.time(2, DAILY.grace));
    t.close(MISSED, t.plan(0, 0));
    assert_eq!(t.vault.status().day, FIRST_DAY + 2);
}

fn challenge(t: T, day: u32, inbox: u256) -> Span<felt252> {
    let mut words = array![(FIRST_DAY + day).into(), inbox];
    for slot in 0_u8..3_u8 {
        words.append(promise_key(slot).x);
        words.append(promise_key(slot).y);
    }
    proof(t.statement(CHALLENGE, words.span()))
}

#[test]
#[feature("safe_dispatcher")]
fn a_challenge_works_once_until_its_phase_ends() {
    for settings in clocks() {
        let t = setup(settings);
        let was = t.print();
        t.refused(was, t.by(ANYONE).safe.challenge(challenge(t, 0, 9)), 'inbox');
        t.lock(0, 9);
        let was = t.print();
        t.by(ANYONE);
        t.refused(was, t.safe.challenge(challenge(t, 0, 8)), 'proof mismatch');
        t.refused(was, t.safe.challenge(challenge(t, 1, 9)), 'proof mismatch');
        t.at(0, settings.clock.challenge_end);
        t.refused(was, t.safe.challenge(challenge(t, 0, 9)), 'challenge window');
        t.at(0, settings.clock.challenge_end - 1).vault.challenge(challenge(t, 0, 9));
        assert!(t.vault.status().cancelled);
        let was = t.print();
        t.refused(was, t.safe.challenge(challenge(t, 0, 9)), 'inbox');
        // The next day starts with a clean inbox.
        t.miss(0);
        assert!(!t.vault.status().cancelled);
        t.seal(1, 0);
    }
}
#[feature("safe_dispatcher")]
fn try_lock(t: T, inbox: u256) -> Result<(), Array<felt252>> {
    t.by(CATALOG).safe.lock(inbox)
}

#[test]
#[feature("safe_dispatcher")]
fn a_lock_is_refused_for_each_broken_rule() {
    for settings in clocks() {
        let clock = settings.clock;
        let t = setup(settings);
        t.hold(0, 9);
        let was = t.print();
        t.at(0, clock.lock - 1);
        t.refused(was, try_lock(t, 9), 'lock window');
        t.at(0, clock.lock_end);
        t.refused(was, try_lock(t, 9), 'lock window');
        t.at(0, clock.lock_end - 1);
        t.refused(was, t.by(ANYONE).safe.lock(9), 'role');
        t.refused(was, try_lock(t, 0), 'inbox');
        t.refused(was, try_lock(t, MODULUS), 'inbox');
        // Attested by one replica, and by two for another day.
        t.by(REPLICAS).vault.attest_inbox(FIRST_DAY, 8);
        t.hold(1, 8);
        t.refused(was, try_lock(t, 8), 'replicas');
        t.refused(was, t.by(FUNDER).safe.attest_inbox(FIRST_DAY, 8), 'role');
        t.by(CATALOG).vault.lock(9);
        t.hold(0, 7);
        let was = t.print();
        t.refused(was, try_lock(t, 7), 'locked');
        // No lock for a day while an earlier one is open.
        t.hold(1, 9);
        t.at(1, clock.lock);
        t.refused(was, try_lock(t, 9), 'lock window');
    }
}

/// What arrived a second before the scheduled lock counts today, the rest tomorrow.
#[test]
fn every_queue_is_cut_at_the_scheduled_lock() {
    for settings in clocks() {
        for late in array![false, true] {
            let t = setup(settings);
            t.funded_members(2);
            let (key_root, (note_root, _)) = (t.vault.key_root(), t.vault.note_tree());
            let mut second = settings.clock.lock;
            if !late {
                second -= 1;
            }
            let now = t.time(1, second);
            t.at(1, second);
            if !late {
                t.exit(Exit { remainder_root: 71, ..t.leave(2, 502, 1_000, now) });
            }
            t.change(0, 2);
            t.exit(t.request(1, now));
            t.decide(0, 555);
            // The lock itself is posted later. Only the schedule counts.
            t.at(1, settings.clock.lock_end - 1).hold(1, 9);
            t.vault.lock(9);
            t.at(1, settings.clock.challenge_end);
            let inputs = t.vault.day_inputs(SEAL, 0);
            assert_eq!(
                (inputs.refresh.len(), inputs.forced.len()), if late {
                    (0, 0)
                } else {
                    (1, 1)
                }
            );
            assert_eq!(inputs.key_root == key_root, late);
            assert_eq!(inputs.note_root == note_root, late);
            if late {
                let was = t.print();
                t.refused(was, t.try_close(SEAL, t.plan(1, 0)), 'late decision');
                t.close(SEAL, t.plan(0, 0));
                assert!(t.vault.member(0).queued && t.vault.forced_exit(1).waiting);
                t.seal(2, 1);
            } else {
                t.close(SEAL, t.plan(1, 0));
            }
            assert!(!t.vault.member(0).queued && !t.vault.forced_exit(1).waiting);
            assert!(t.vault.decision(0).settled);
        }
    }
}

/// A key change after the lock used to invalidate the close that was being proven.
#[test]
fn a_key_change_does_not_disturb_a_pending_close() {
    let t = setup(small(DAILY));
    t.members(2);
    t.lock(1, 9);
    t.at(1, DAILY.challenge_end);
    let close = t.plan(0, 0);
    let statement = t.vault.close_statement(SEAL, close);
    t.agree(statement);
    t.change(0, 2);
    t.change(1, 2);
    t.exit(t.request(0, t.time(1, DAILY.challenge_end)));
    assert_eq!(t.vault.close_statement(SEAL, close), statement);
    t.vault.seal(close, proof(statement));
    // The changes count on the next day.
    t.lock(2, 9);
    let inputs = t.vault.day_inputs(SEAL, 0);
    assert_eq!(inputs.refresh.len(), 2);
    assert_eq!(inputs.key_root, t.vault.key_root());
}

/// Roots are kept for several locks when closes are late.
#[test]
fn a_late_close_leaves_the_next_lock_intact() {
    let t = setup(Settings { refresh: 3, ..small(DAILY) });
    t.members(3);
    t.at(1, DAILY.lock).change(0, 2);
    t.at(2, DAILY.lock - 1).change(1, 2);
    let at_lock = t.vault.key_root();
    t.at(2, DAILY.lock).close(MISSED, t.plan(0, 0));
    t.change(2, 2);
    t.lock(2, 9);
    assert_eq!(t.vault.day_inputs(SEAL, 0).key_root, at_lock);
    // A missed day has no orders, so it proves against no key, note or inbox root.
    let missed = t.vault.day_inputs(MISSED, 0);
    assert_eq!((missed.key_root, missed.note_root, missed.inbox_root), (0, 0, 0));
}

fn order(inputs: DayInputs) -> Array<u32> {
    let mut found = array![];
    for entry in inputs.refresh {
        found.append(*entry.index);
    }
    for entry in inputs.forced {
        found.append(10 + *entry.index);
    }
    found
}
#[test]
fn enrolments_come_first_and_the_rest_waits_in_order() {
    let t = setup(small(DAILY));
    t.members(2);
    t.change(1, 2);
    t.change(0, 2);
    t.enrol(2);
    t.exit(t.request(1, t.time(1, 0)));
    t.exit(t.request(0, t.time(1, 0)));
    for expected in array![array![2, 1, 11], array![0, 10], array![]] {
        let day = t.vault.status().day - FIRST_DAY;
        t.at(day + 1, 0);
        assert_eq!(order(t.vault.day_inputs(MISSED, 0)), expected);
        t.miss(day);
    }
}

/// A claim may show a marker that was spent first, or repeat one inside the close.
#[test]
fn spent_and_repeated_markers_are_accepted() {
    let (t, good) = sealable();
    t.close(SEAL, Close { markers: array![7, 500].span(), ..good });
    t.lock(2, 9);
    t.at(2, DAILY.challenge_end);
    t.close(SEAL, Close { markers: array![8, 8].span(), ..t.plan(0, 0) });
    assert!(t.vault.is_spent(7) && t.vault.is_spent(8));
}

#[test]
#[feature("safe_dispatcher")]
fn a_vault_short_of_money_stops() {
    let (t, good) = sealable();
    t.token.burn(t.vault.contract_address, 1);
    let was = t.print();
    refused(t.safe.custody(), 'deficit');
    t.refused(was, t.try_close(SEAL, good), 'deficit');
    t.token.mint(t.vault.contract_address, 1);
    t.close(SEAL, good);
}

#[test]
fn a_full_note_tree_accepts_no_more_batches() {
    let t = setup(Settings { note_depth: 1, ..small(DAILY) });
    t.miss(0);
    t.miss(1);
    t.at(3, 0);
    let was = t.print();
    t.refused(was, t.try_close(MISSED, t.plan(0, 0)), 'note tree full');
}

/// Leaving stays possible when a freeze is due. New work does not.
#[test]
#[feature("safe_dispatcher")]
fn nothing_new_starts_once_a_freeze_is_due() {
    for settings in clocks() {
        let t = setup(settings);
        t.miss(0);
        t.confirm(0, 0, 0, 555);
        let deadline = t.vault.status().deadline;
        for (now, reason) in array![(deadline, 'freeze due'), (deadline + 1, 'frozen')] {
            snforge_std::start_cheat_block_timestamp_global(now);
            if reason == 'frozen' {
                t.by(ANYONE).vault.freeze();
            } else {
                let was = t.print();
                t.refused(was, t.by(ISSUER).safe.post_decision(FIRST_DAY, 555), reason);
            }
            let was = t.print();
            t.refused(was, t.by(ANYONE).safe.challenge(challenge(t, 1, 9)), reason);
            let tomorrow = (now / settings.clock.day).try_into().unwrap() + 1;
            t.refused(was, t.by(CATALOG).safe.publish_catalog(tomorrow, array![].span()), reason);
        }
    }
}

#[test]
#[feature("safe_dispatcher")]
fn only_the_two_close_kinds_have_inputs() {
    let t = setup(small(DAILY));
    refused(t.safe.day_inputs(0, 0), 'kind');
    refused(t.safe.day_inputs(3, 0), 'kind');
}
