//! Tickets, direct collection, forced exits, late awards and everything after a freeze.
use sepolia_asset::hashing::{MODULUS, chain};
use sepolia_asset::protocol::{
    ACCOUNT, CORRECTION, Close, Exit, IVaultDispatcherTrait, IVaultSafeDispatcherTrait, MISSED,
    NOTES, ORDINARY,
};
use sepolia_asset::settings::{DAILY, SHORT, Settings};
use snforge_std::{
    EventSpyTrait, EventsFilterTrait, map_entry_address, spy_events,
    start_cheat_block_timestamp_global, store,
};
use starknet::ContractAddress;
use crate::support::{
    ANYONE, EXTRA_INPUT, FIRST_DAY, FUNDER, ISSUER, PAYEE, PAYER, REENTER, REJECT, Steps, T,
    account, act, clocks, proof, root_with, setup, small,
};

#[test]
#[feature("safe_dispatcher")]
fn a_ticket_is_refused_for_each_broken_rule_and_paid_once() {
    let t = setup(small(DAILY));
    t.deposit(1_000_000);
    t.at(1, 0).close(MISSED, t.plan(0, 600));
    let (root, _) = t.vault.note_tree();
    let to = account(PAYEE);
    let good = proof(t.collect_statement(root, 501, 600, to));
    t.by(ANYONE);
    let was = t.print();
    let unknown = proof(t.collect_statement(5, 501, 600, to));
    t.refused(was, t.safe.collect(5, 501, 600, to, unknown), 'note root');
    // The root of an empty tree was never recorded.
    t.refused(was, t.safe.collect(0, 501, 600, to, good), 'note root');
    t.refused(was, t.safe.collect(root, 502, 600, to, good), 'proof mismatch');
    t.refused(was, t.safe.collect(root, 501, 599, to, good), 'proof mismatch');
    t.refused(was, t.safe.collect(root, 501, 600, account(PAYER), good), 'proof mismatch');
    let statement = t.collect_statement(root, 501, 600, to);
    t.refused(was, t.safe.collect(root, 501, 600, to, act(REJECT, statement)), 'proof');
    t
        .refused(
            was, t.safe.collect(root, 501, 600, to, act(EXTRA_INPUT, statement)), 'proof mismatch',
        );
    t
        .refused(
            was,
            t.safe.collect(root, 501, 600, to, act(REENTER, statement)),
            'ReentrancyGuard: reentrant call',
        );
    t.refused(was, t.try_collect(0, 600), 'marker');
    t.refused(was, t.safe.collect(root, MODULUS, 600, to, proof(1)), 'field');
    t.refused(was, t.try_collect(501, 0), 'amount');
    t.refused(was, t.try_collect(501, 601), 'amount');
    for bad in destinations(t) {
        let proof = proof(t.collect_statement(root, 501, 600, bad));
        t.refused(was, t.safe.collect(root, 501, 600, bad, proof), 'destination');
    }
    t.collect(501, 600);
    assert_eq!((t.balance(PAYEE), t.books().tickets), (600, 0));
    // The same proof again, with other tickets open.
    t.at(2, 0).close(MISSED, t.plan(0, 700));
    t.by(ANYONE);
    let was = t.print();
    t.refused(was, t.safe.collect(root, 501, 600, to, good), 'spent');
    // An older root stays good, before and after a freeze.
    let again = proof(t.collect_statement(root, 502, 300, to));
    t.vault.collect(root, 502, 300, to, again);
    t.at(2, DAILY.lock);
    t.vault.collect(root, 503, 100, to, proof(t.collect_statement(root, 503, 100, to)));
    t.freeze();
    t.vault.collect(root, 504, 300, to, proof(t.collect_statement(root, 504, 300, to)));
    assert_eq!((t.balance(PAYEE), t.books().tickets), (1_300, 0));
}
fn destinations(t: T) -> Array<ContractAddress> {
    array![account(0), t.vault.contract_address, t.token.contract_address]
}

/// One member can hold a proof while another leaves. Both used to need the newest root.
#[test]
fn two_exits_prepared_together_both_succeed() {
    let t = setup(small(DAILY));
    t.funded_members(2);
    let commitments = array![61, 0].span();
    let first = Exit {
        remainder_root: 71, commitments, ..t.leave(NOTES, 500, 1_000, t.time(1, 0)),
    };
    let second = Exit { remainder_root: 72, ..t.leave(NOTES, 501, 2_000, t.time(1, 0)) };
    assert_eq!(first.note_root, second.note_root);
    let mut events = spy_events();
    t.exit(first);
    t.exit(second);
    // The leaf comes with its position and with the commitments that open it.
    let events = events.get_events().emitted_by(t.vault.contract_address);
    let (_, leaf) = events.events.at(0);
    assert_eq!(leaf.keys, @array![selector!("LeafAppended"), 1]);
    assert_eq!(leaf.data.span().slice(4, 5), array![2, 61, 0, 0, 0].span());
    assert_eq!((t.balance(PAYEE), t.books().paid_out), (3_000, 3_000));
    let leaves = array![
        chain('BATCH', array![1_000_101].span()), chain('EXIT-BATCH', array![71].span()),
        chain('EXIT-BATCH', array![72].span()),
    ];
    assert_eq!(t.vault.note_tree(), (root_with(leaves.span(), 8), 3));
}

#[test]
#[feature("safe_dispatcher")]
fn a_direct_collection_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.funded_members(2);
    let good = t.leave(NOTES, 500, 1_000, t.time(1, 0));
    let was = t.print();
    let mut cases = array![
        (Exit { note_root: 5, ..good }, 'note root'), (Exit { note_root: 0, ..good }, 'note root'),
        (Exit { key_root: 5, ..good }, 'key root'), (Exit { clock: t.time(1, 1), ..good }, 'clock'),
        (Exit { markers: array![500].span(), ..good }, 'markers'),
        (Exit { markers: array![500, 0, 0].span(), ..good }, 'markers'),
        (Exit { markers: array![0, 500].span(), ..good }, 'markers'),
        (Exit { commitments: array![].span(), ..good }, 'markers'),
        (Exit { commitments: array![0, 0, 0].span(), ..good }, 'markers'),
        (Exit { markers: array![500, 500].span(), ..good }, 'spent'),
        (Exit { amount: 0, ..good }, 'amount'), (Exit { amount: 1_000_001, ..good }, 'amount'),
        (Exit { position: 1, ..good }, 'markers'), (Exit { source: 0, ..good }, 'source'),
        (Exit { source: 4, ..good }, 'source'),
        (Exit { source: ACCOUNT, note_root: 0, ..good }, 'not in effect'),
    ];
    for destination in destinations(t) {
        cases.append((Exit { destination, ..good }, 'destination'));
    }
    while let Some((exit, reason)) = cases.pop_front() {
        t.refused(was, t.try_exit(exit), reason);
    }
    for exit in array![
        Exit { markers: array![500, MODULUS].span(), ..good },
        Exit { remainder_root: MODULUS, ..good },
        Exit { commitments: array![0, MODULUS].span(), ..good },
    ] {
        t.refused(was, t.safe.exit(exit, proof(1)), 'field');
    }
    let statement = t.exit_statement(good);
    for changed in array![
        Exit { amount: 999, ..good }, Exit { destination: account(PAYER), ..good },
        Exit { remainder_root: 71, ..good }, Exit { clock: t.time(1, 0) - 1, ..good },
        Exit { commitments: array![61, 0].span(), ..good },
        Exit { markers: array![500, 501].span(), ..good },
    ] {
        t.refused(was, t.safe.exit(changed, proof(statement)), 'proof mismatch');
    }
    t.refused(was, t.safe.exit(good, act(REJECT, statement)), 'proof');
    t.refused(was, t.safe.exit(good, act(REENTER, statement)), 'ReentrancyGuard: reentrant call');
    t.exit(Exit { markers: array![500, 501].span(), ..good });
    let was = t.print();
    t.refused(was, t.try_exit(good), 'spent');
    t.refused(was, t.try_exit(Exit { markers: array![502, 501].span(), ..good }), 'spent');
    // What was paid out is no longer there to be paid.
    t.refused(was, t.try_exit(t.leave(NOTES, 503, 999_001, t.time(1, 0))), 'amount');
    t.exit(t.leave(NOTES, 503, 999_000, t.time(1, 0)));
    assert_eq!(t.held(), 0);
}

/// Notes may be spent by orders between the scheduled lock and the end of the seal window.
#[test]
fn direct_collection_stops_only_while_a_day_can_be_sealed() {
    for settings in clocks() {
        let clock = settings.clock;
        let t = setup(settings);
        t.funded_members(1);
        let at = |second: u64| t.at(1, second).leave(NOTES, 500 + second.into(), 1, 5);
        t.exit(at(clock.lock - 1));
        let was = t.print();
        t.refused(was, t.try_exit(at(clock.lock)), 'day locked');
        t.refused(was, t.try_exit(at(clock.seal_end - 1)), 'day locked');
        t.exit(at(clock.seal_end));
        // While the first day is still open, the lock of the second does not count.
        t.at(2, clock.lock).exit(t.leave(NOTES, 400, 1, 5));
        t.miss(1);
        let was = t.at(2, clock.lock).print();
        t.refused(was, t.try_exit(t.leave(NOTES, 401, 1, 5)), 'day locked');
        // Once the day is sealed nothing pending can use the marker.
        t.seal(2, 0);
        t.exit(t.leave(NOTES, 401, 1, 5));
    }
}

/// A replaced key keeps working for exactly the overlap.
#[test]
fn an_old_key_root_expires_to_the_second() {
    for settings in clocks() {
        let overlap = settings.clock.key_overlap;
        let t = setup(settings);
        t.funded_members(2);
        let exit = t.leave(NOTES, 500, 1, 5);
        t.at(1, 10).change(0, 2);
        t.at(1, 20).change(1, 2);
        t.at(1, 10 + overlap);
        let was = t.print();
        t.refused(was, t.try_exit(exit), 'key root');
        t.at(1, 9 + overlap).exit(exit);
        t.at(1, 10 + overlap).exit(t.leave(NOTES, 501, 1, 5));
    }
}

#[test]
fn a_forced_exit_is_refused_for_each_broken_rule() {
    for settings in clocks() {
        let overlap = settings.clock.key_overlap;
        let t = setup(settings);
        t.funded_members(2);
        // Member 2 has joined but no close has processed it.
        t.enrol(2);
        let now = t.time(1, overlap + 1);
        t.at(1, overlap + 1);
        let good = t.request(0, now - overlap);
        let was = t.print();
        let mut cases = array![
            (Exit { clock: now - overlap - 1, ..good }, 'clock'),
            (Exit { clock: now + 1, ..good }, 'clock'), (Exit { position: 0, ..good }, 'position'),
            (Exit { position: 3, ..good }, 'inactive member'),
            (Exit { position: 4, ..good }, 'member'), (Exit { amount: 1, ..good }, 'forced exit'),
            (Exit { remainder_root: 71, ..good }, 'forced exit'),
            (Exit { note_root: t.leave(NOTES, 5, 1, 5).note_root, ..good }, 'forced exit'),
            (Exit { markers: array![0, 5].span(), ..good }, 'forced exit'),
            (Exit { key_root: 5, ..good }, 'key root'),
        ];
        for destination in destinations(t) {
            cases.append((Exit { destination, ..good }, 'destination'));
        }
        while let Some((exit, reason)) = cases.pop_front() {
            t.refused(was, t.try_exit(exit), reason);
        }
        t.exit(good);
        let was = t.print();
        t.refused(was, t.try_exit(t.request(0, now)), 'exit waiting');
        t.miss(1);
        assert!(!t.vault.forced_exit(0).waiting);
        // The same request, or an older one, cannot be sent again.
        t.at(1, overlap + 1);
        let was = t.print();
        t.refused(was, t.try_exit(good), 'clock');
        t.exit(t.request(0, now - overlap + 1));
        t.freeze();
        let was = t.print();
        t.refused(was, t.try_exit(t.request(1, t.vault.status().frozen_at)), 'frozen');
    }
}

#[test]
fn an_account_leaves_after_a_freeze_once() {
    for settings in clocks() {
        let clock = settings.clock;
        let t = setup(settings);
        t.funded_members(2);
        t.freeze();
        let effective = t.time(1, 0);
        let good = t.leave(ACCOUNT, 500, 400_000, effective);
        let was = t.print();
        t.refused(was, t.try_exit(Exit { clock: effective - 1, ..good }), 'clock');
        t.refused(was, t.try_exit(Exit { note_root: 5, ..good }), 'note root');
        t.refused(was, t.try_exit(Exit { amount: 1_000_001, ..good }), 'amount');
        t.refused(was, t.try_exit(Exit { source: NOTES, ..good }), 'note root');
        t.exit(Exit { remainder_root: 71, ..good });
        let was = t.print();
        t.refused(was, t.try_exit(good), 'spent');
        t.exit(t.leave(ACCOUNT, 501, 500_000, effective));
        // Notes can be paid at any second now, also between a lock and the end of a seal window.
        t.at(8, clock.lock).exit(t.leave(NOTES, 502, 100_000, effective));
        assert_eq!((t.balance(PAYEE), t.held()), (1_000_000, 0));
    }
}

/// A close can be sealed before its day ends. A freeze that follows waits for it to take effect.
#[test]
fn an_account_waits_until_the_last_close_takes_effect() {
    let t = setup(small(DAILY));
    t.funded_members(1);
    t.seal(1, 0);
    // This decision comes due late on day 3, after days 2 and 3 are sealed.
    t.at(1, DAILY.seal_end).decide(0, 555);
    t.seal(2, 0);
    t.seal(3, 0);
    t.at(3, DAILY.seal_end).by(ANYONE).vault.freeze();
    assert_eq!(t.vault.status().effective_at, t.time(4, 0));
    let good = t.leave(ACCOUNT, 500, 1_000_000, t.time(4, 0));
    let was = t.print();
    t.refused(was, t.try_exit(good), 'clock');
    t.at(3, DAILY.day - 1);
    t.refused(was, t.try_exit(Exit { clock: 5, ..good }), 'not in effect');
    t.at(4, 0).exit(good);
}

const BATCH: u256 = 81;
const BULLETIN: u256 = 82;
fn award(t: T, number: u32, snapshot: u256, funding: u64, batch: u256) {
    let statement = t.award_statement(number, snapshot, funding, batch, BULLETIN);
    assert_eq!(t.vault.award_statement(number, batch, BULLETIN), statement);
    t.agree(statement);
    t.vault.award(number, batch, BULLETIN, proof(statement));
}

/// Two closed days, a settled decision, a funded correction and a funded day that never closes.
fn frozen_with_work(settings: Settings) -> T {
    let t = setup(settings);
    t.funded_members(1);
    t.fund(40);
    t.decide(0, 555);
    t.seal(1, 1);
    t.at(2, 0).fund(9);
    assert_eq!(t.correct(0, 50, 600), 1);
    t.freeze();
    t
}

#[test]
#[feature("safe_dispatcher")]
fn a_late_award_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.funded_members(1);
    t.decide(0, 555);
    let statement = t.award_statement(0, 1_000_102, 0, BATCH, BULLETIN);
    t.agree(statement);
    let good = proof(statement);
    let was = t.print();
    t.refused(was, t.safe.award(0, BATCH, BULLETIN, good), 'not frozen');
    t.freeze();
    // The freeze itself changes no word of the statement.
    let was = t.print();
    t.refused(was, t.safe.award(1, BATCH, BULLETIN, good), 'decision');
    t.refused(was, t.safe.award(0, 0, BULLETIN, good), 'empty root');
    t.refused(was, t.safe.award(0, BATCH, 0, good), 'empty root');
    t.refused(was, t.safe.award(0, MODULUS, BULLETIN, good), 'field');
    t.refused(was, t.safe.award(0, BATCH, MODULUS, good), 'field');
    // Another batch or bulletin was never attested.
    t.refused(was, t.safe.award(0, BATCH + 1, BULLETIN, good), 'replicas');
    t.refused(was, t.safe.award(0, BATCH, BULLETIN + 1, good), 'replicas');
    t.refused(was, t.safe.award(0, BATCH, BULLETIN, proof(statement + 1)), 'proof mismatch');
    t.refused(was, t.safe.award(0, BATCH, BULLETIN, act(REJECT, statement)), 'proof');
    t
        .refused(
            was,
            t.safe.award(0, BATCH, BULLETIN, act(REENTER, statement)),
            'ReentrancyGuard: reentrant call',
        );
    t.vault.award(0, BATCH, BULLETIN, good);
    assert_eq!(t.books().total, 1_000_000);
    let was = t.print();
    t.refused(was, t.safe.award(0, BATCH, BULLETIN, good), 'settled');
}

#[test]
#[feature("safe_dispatcher")]
fn late_awards_import_each_amount_once_and_in_any_order() {
    let t = frozen_with_work(small(DAILY));
    let books = t.books();
    assert_eq!((books.funding, books.corrections, books.total), (9, 50, 1_000_040));
    // The unclosed day first, although an older decision is waiting. Only it uses funding.
    let unclosed = t.decide(2, 700);
    let closed = t.decide(1, 701);
    assert_eq!((unclosed, closed), (2, 3));
    award(t, unclosed, 0, 9, 81);
    assert_eq!((t.books().funding, t.books().total), (0, 1_000_049));
    award(t, closed, 2_000_102, 0, 82);
    assert_eq!(t.books().total, 1_000_049);
    award(t, 1, 1_000_102, 0, 83);
    assert_eq!((t.books().corrections, t.books().total), (0, 1_000_099));
    // With a decision for the unclosed day, its funding never goes back.
    t.at(30, 0);
    let was = t.print();
    t.refused(was, t.by(FUNDER).safe.refund_funding(), 'refund');
    t.exit(t.leave(ACCOUNT, 500, 1_000_099, t.time(2, 0)));
    assert_eq!(t.held(), 0);
}

/// The vault can only hold a correction whose day is settled, so this state is planted.
#[test]
#[feature("safe_dispatcher")]
fn a_late_correction_needs_its_day_settled() {
    let t = frozen_with_work(small(SHORT));
    let key = array![FIRST_DAY.into()].span();
    store(t.vault.contract_address, map_entry_address(selector!("decided"), key), array![0].span());
    let was = t.print();
    t.refused(was, t.safe.award(1, BATCH, BULLETIN, proof(1)), 'day not settled');
}

#[feature("safe_dispatcher")]
fn try_post(t: T, day: u32, score_root: u256) -> Result<u32, Array<felt252>> {
    t.by(ISSUER).safe.post_decision(FIRST_DAY + day, score_root)
}
#[test]
#[feature("safe_dispatcher")]
fn decisions_after_a_freeze_stop_at_the_final_cutoff() {
    for settings in clocks() {
        let grace = settings.clock.grace;
        let t = frozen_with_work(settings);
        t.confirm(1, ORDINARY, 0, 555);
        t.confirm(2, ORDINARY, 0, 555);
        t.confirm(3, ORDINARY, 0, 555);
        t.confirm(1, ORDINARY, 0, 556);
        t.confirm(1, ORDINARY, 0, 557);
        t.confirm(0, CORRECTION, 50, 601);
        // Day 3 comes after the unclosed day.
        t.at(4, 0);
        let was = t.print();
        t.refused(was, try_post(t, 3, 555), 'decision day');
        t.refused(was, try_post(t, 0, 555), 'decided');
        // The correction arrived before the lock of a day that will never close.
        t.refused(was, t.by(ISSUER).safe.replace_decision(1, 601), 'decision locked');
        let cutoff = t.vault.status().frozen_at + grace;
        start_cheat_block_timestamp_global(cutoff - 1);
        let number = try_post(t, 1, 555).unwrap();
        t.vault.replace_decision(number, 556);
        start_cheat_block_timestamp_global(cutoff);
        let was = t.print();
        t.refused(was, try_post(t, 2, 555), 'final cutoff');
        t.refused(was, t.safe.replace_decision(number, 557), 'final cutoff');
        award(t, 1, 1_000_102, 0, 83);
    }
}

/// From an empty vault to an empty vault, with every kind of day and exit on the way.
#[test]
fn a_whole_life_pays_everyone_and_ends_empty() {
    let t = setup(small(DAILY));
    let money = t.balance(PAYER) + t.balance(FUNDER);
    t.deposit(1_000_000);
    t.enrol(0);
    t.enrol(1);
    t.seal(0, 0);
    // A funded day with a returned deposit and a withdrawal ticket.
    t.at(1, 0).deposit(300_000);
    t.fund(60);
    t.lock(1, 9);
    t.at(1, DAILY.challenge_end);
    let plan = t.plan(0, 600);
    t
        .close(
            sepolia_asset::protocol::SEAL,
            Close { returned: 1, next_total: plan.next_total - 300_000, ..plan },
        );
    t.by(ANYONE).vault.refund(1);
    t.collect(901, 600);
    // A cancelled day, missed, while a forced exit and a key change wait.
    t.at(2, 0).decide(1, 555);
    t.change(0, 2);
    t.exit(t.request(1, t.time(2, 0)));
    t.at(3, 0).close(MISSED, t.plan(1, 250_000));
    t.collect(902, 250_000);
    t.exit(t.leave(NOTES, 500, 40, t.time(3, 0)));
    // The last day is funded, takes a deposit and never closes.
    t.deposit(100_000);
    t.fund(7);
    t.freeze();
    t.by(ANYONE).vault.refund(2);
    award(t, t.decide(3, 700), 0, 7, 84);
    let rest = t.books().total - t.books().paid_out;
    t.exit(Exit { remainder_root: 71, ..t.leave(ACCOUNT, 501, rest - 5, t.time(3, 0)) });
    t.exit(t.leave(NOTES, 502, 5, t.time(3, 0)));
    assert_eq!(t.held(), 0);
    assert_eq!(t.balance(PAYEE) + t.balance(PAYER) + t.balance(FUNDER), money);
}
