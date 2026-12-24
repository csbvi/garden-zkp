//! Enrolment, key changes, the catalog and the replaceable seats.
use sepolia_asset::catalog::{CLOSING, ENDED, Entry, NONE, OPEN, duration};
use sepolia_asset::hashing::{MODULUS, chain, pack};
use sepolia_asset::protocol::{
    IVaultDispatcherTrait, IVaultSafeDispatcherTrait, KEYS, Keys, MISSED, OPERATOR, Point, REPLICA,
    Seat,
};
use sepolia_asset::settings::{DAILY, SHORT};
use crate::support::{
    ANYONE, CATALOG, FIRST_DAY, FUNDER, ISSUER, OPERATORS, REPLICAS, Steps, T, account, clocks,
    key_leaf, keys, point, proof, root_with, setup, small, subject,
};

#[feature("safe_dispatcher")]
fn try_enrol(t: T, index: u32, subject: u256, keys: Keys) -> Result<u32, Array<felt252>> {
    t.by(CATALOG).safe.enrol(subject, keys, t.enrol_proof(index))
}

#[test]
#[feature("safe_dispatcher")]
fn an_enrolment_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.enrol(0);
    let was = t.print();
    let good = keys(1, 1);
    t.refused(was, t.by(FUNDER).safe.enrol(subject(1), good, t.enrol_proof(1)), 'role');
    t.refused(was, try_enrol(t, 1, 0, good), 'subject');
    t.refused(was, try_enrol(t, 1, subject(0), good), 'subject');
    t.refused(was, try_enrol(t, 1, MODULUS, good), 'field');
    let none = Point { x: 0, y: 0 };
    let high = Point { x: MODULUS, y: 1 };
    let identity = Point { x: 0, y: 1 };
    t.refused(was, try_enrol(t, 1, subject(1), Keys { spend: identity, ..good }), 'key');
    t.refused(was, try_enrol(t, 1, subject(1), Keys { spend: none, ..good }), 'key');
    t.refused(was, try_enrol(t, 1, subject(1), Keys { view: none, ..good }), 'key');
    t.refused(was, try_enrol(t, 1, subject(1), Keys { spend: high, ..good }), 'key');
    t.refused(was, try_enrol(t, 1, subject(1), Keys { recovery: MODULUS, ..good }), 'field');
    // Another position, epoch or key gives another statement.
    t.refused(was, try_enrol(t, 2, subject(1), good), 'proof mismatch');
    let words = array![1, 0, key_leaf(1, 1), subject(1), 2];
    let epoch = proof(t.statement(KEYS, words.span()));
    t.refused(was, t.safe.enrol(subject(1), good, epoch), 'proof mismatch');
    t.refused(was, try_enrol(t, 1, subject(1), keys(1, 2)), 'proof mismatch');
    for index in array![1, 2, 3] {
        t.enrol(index);
    }
    let was = t.print();
    t.refused(was, try_enrol(t, 4, subject(4), keys(4, 1)), 'members full');
    let leaves = array![key_leaf(0, 1), key_leaf(1, 1), key_leaf(2, 1), key_leaf(3, 1)];
    assert_eq!(t.vault.key_root(), root_with(leaves.span(), 2));
}

#[test]
#[feature("safe_dispatcher")]
fn a_key_change_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.enrol(0);
    t.by(ANYONE);
    let was = t.print();
    t.refused(was, t.safe.change_keys(1, keys(1, 2), t.change_proof(1, 2)), 'member');
    // The enrolment is still waiting.
    t.refused(was, t.safe.change_keys(0, keys(0, 2), t.change_proof(0, 2)), 'key queued');
    t.miss(0);
    let was = t.print();
    let good = keys(0, 2);
    t.refused(was, t.safe.change_keys(0, good, t.change_proof(0, 3)), 'proof mismatch');
    t.refused(was, t.safe.change_keys(0, keys(0, 3), t.change_proof(0, 2)), 'proof mismatch');
    let (old, leaf) = (key_leaf(0, 1), key_leaf(0, 2));
    for words in array![
        // Another previous leaf, member or position.
        array![0, 0, leaf, subject(0), 2],
        array![0, old, leaf, subject(1), 2],
        array![1, old, leaf, subject(0), 2],
    ] {
        let proof = proof(t.statement(KEYS, words.span()));
        t.refused(was, t.safe.change_keys(0, good, proof), 'proof mismatch');
    }
    let none = Keys { view: Point { x: 0, y: 0 }, ..good };
    t.refused(was, t.safe.change_keys(0, none, t.change_proof(0, 2)), 'key');
    t.change(0, 2);
    let was = t.print();
    t.refused(was, t.safe.change_keys(0, keys(0, 3), t.change_proof(0, 3)), 'key queued');
    t.miss(1);
    t.change(0, 3);
    // After a freeze nothing is queued, so changes can follow each other.
    t.freeze();
    t.change(0, 4);
    t.change(0, 5);
    assert_eq!(t.vault.member(0).epoch, 5);
}

/// Two members can prepare changes at the same time.
#[test]
fn key_changes_do_not_depend_on_each_other() {
    let t = setup(small(DAILY));
    t.members(2);
    let (first, second) = (t.change_proof(0, 2), t.change_proof(1, 2));
    t.by(ANYONE).vault.change_keys(0, keys(0, 2), first);
    t.vault.change_keys(1, keys(1, 2), second);
    assert_eq!(t.vault.key_root(), root_with(array![key_leaf(0, 2), key_leaf(1, 2)].span(), 2),);
}

#[test]
#[feature("safe_dispatcher")]
fn intake_ends_to_the_second_and_needs_every_earlier_day_closed() {
    for settings in clocks() {
        let end = settings.clock.admission_end;
        let t = setup(settings);
        t.at(0, end);
        let was = t.print();
        t.refused(was, t.by(ANYONE).safe.deposit(100_000, 77), 'intake');
        t.refused(was, t.by(FUNDER).safe.fund_day(FIRST_DAY, 5), 'intake');
        t.refused(was, try_enrol(t, 0, subject(0), keys(0, 1)), 'intake');
        t.at(0, end - 1);
        t.deposit(100_000);
        t.fund(5);
        t.enrol(0);
        // The first day is still open on the second.
        t.at(1, 0);
        let was = t.print();
        t.refused(was, t.by(ANYONE).safe.deposit(100_000, 77), 'intake');
        t.miss(0);
        t.deposit(100_000);
        // A day sealed early opens the next one only when it begins.
        t.seal(1, 0);
        t.at(1, settings.clock.day - 1);
        let was = t.print();
        t.refused(was, t.by(ANYONE).safe.deposit(100_000, 77), 'day not started');
        t.at(2, 0).deposit(100_000);
    }
}

fn round(node: u8, number: u32, owner: u8, seeder: u8, fee: u16) -> Entry {
    let duration = duration(fee);
    Entry { node, owner, round: number, seeder, fee, payback: 2000, duration, release: 0, phase: 1 }
}
fn empty(node: u8, number: u32, owner: u8) -> Entry {
    let (fee, duration) = (0, 800);
    Entry {
        node, owner, round: number, seeder: 0, fee, payback: 0, duration, release: 0, phase: 0,
    }
}
fn leaf(e: Entry) -> u256 {
    let fields = array![
        (e.node.into(), 8), (e.owner.into(), 8), (e.round.into(), 32), (e.seeder.into(), 8),
        (e.fee.into(), 16), (e.payback.into(), 16), (e.duration.into(), 16), (e.release.into(), 32),
        (e.phase.into(), 8),
    ];
    chain('ENTRY', array![pack(fields.span())].span())
}
#[feature("safe_dispatcher")]
fn try_publish(t: T, day: u32, entries: Array<Entry>) -> Result<(), Array<felt252>> {
    t.by(CATALOG).safe.publish_catalog(FIRST_DAY + day, entries.span())
}
fn publish(t: T, day: u32, entries: Array<Entry>) {
    t.by(CATALOG).vault.publish_catalog(FIRST_DAY + day, entries.span());
}

#[test]
#[feature("safe_dispatcher")]
fn a_catalog_is_refused_for_each_broken_rule() {
    let t = setup(small(DAILY));
    t.members(2);
    // Member 2 has joined but is not active yet.
    t.enrol(2);
    let was = t.print();
    let good = round(0, 1, 1, 2, 1500);
    t.refused(was, t.by(ISSUER).safe.publish_catalog(FIRST_DAY + 2, array![good].span()), 'role');
    // Only for tomorrow.
    t.refused(was, try_publish(t, 1, array![good]), 'catalog day');
    t.refused(was, try_publish(t, 3, array![good]), 'catalog day');
    t.refused(was, try_publish(t, 2, array![]), 'catalog day');
    // Nodes in order, once, and only existing ones.
    let other = empty(1, 0, 2);
    t.refused(was, try_publish(t, 2, array![other, good]), 'node order');
    t.refused(was, try_publish(t, 2, array![good, good]), 'node order');
    t.refused(was, try_publish(t, 2, array![round(2, 1, 1, 2, 1500)]), 'node order');
    // One node for each member, counting entries that are not published today.
    t.refused(was, try_publish(t, 2, array![good, empty(1, 0, 1)]), 'one node each');
    let mut cases = array![
        (Entry { owner: 3, ..good }, 'inactive member'),
        (Entry { seeder: 3, ..good }, 'inactive member'), (Entry { owner: 4, ..good }, 'member'),
        (Entry { owner: 0, ..good }, 'owner'), (Entry { seeder: 0, ..good }, 'owner'),
        (Entry { round: 0, ..good }, 'round'), (Entry { fee: 799, ..good }, 'fee'),
        (Entry { fee: 2001, ..good }, 'fee'), (Entry { duration: 405, ..good }, 'terms'),
        (Entry { payback: 999, ..good }, 'payback'), (Entry { payback: 5001, ..good }, 'payback'),
        (Entry { release: 1, ..good }, 'terms'),
        (Entry { phase: CLOSING, ..good }, 'phase'), (Entry { phase: ENDED, ..good }, 'phase'),
        (Entry { phase: 4, ..good }, 'entry'), (Entry { round: 1, ..empty(0, 0, 1) }, 'vacant'),
        (Entry { seeder: 2, ..empty(0, 0, 1) }, 'vacant'),
        (Entry { fee: 800, ..empty(0, 0, 1) }, 'vacant'),
        (Entry { duration: 125, ..empty(0, 0, 1) }, 'vacant'),
        (Entry { payback: 2000, ..empty(0, 0, 1) }, 'vacant'),
        (Entry { release: 1, ..empty(0, 0, 1) }, 'vacant'),
    ];
    while let Some((entry, reason)) = cases.pop_front() {
        t.refused(was, try_publish(t, 2, array![entry]), reason);
    }
    publish(t, 2, array![good, other]);
    let root = root_with(array![leaf(good), leaf(other)].span(), 1);
    assert_eq!(t.vault.catalog_root(FIRST_DAY + 2), root);
    let today = array![leaf(empty(0, 0, 0)), leaf(empty(1, 0, 0))];
    assert_eq!(t.vault.catalog_root(FIRST_DAY + 1), root_with(today.span(), 1));
    let was = t.print();
    t.refused(was, try_publish(t, 2, array![other]), 'catalog day');
}

/// Terms are fixed for a round, and phases move forward one at a time.
#[test]
fn a_round_runs_through_its_phases() {
    let t = setup(small(SHORT));
    t.members(3);
    let open = round(0, 5, 1, 2, 800);
    publish(t, 2, array![open]);
    t.miss(1);
    let was = t.print();
    let mut cases = array![
        (Entry { round: 6, ..open }, 'terms'), (Entry { owner: 3, ..open }, 'terms'),
        (Entry { seeder: 1, ..open }, 'terms'),
        (Entry { fee: 801, duration: duration(801), ..open }, 'terms'),
        (Entry { payback: 2001, ..open }, 'terms'),
        (Entry { phase: ENDED, ..open }, 'phase'), (empty(0, 5, 1), 'phase'),
    ];
    while let Some((entry, reason)) = cases.pop_front() {
        t.refused(was, try_publish(t, 3, array![entry]), reason);
    }
    let closing = Entry { phase: CLOSING, ..open };
    publish(t, 3, array![closing]);
    t.miss(2);
    let was = t.print();
    t.refused(was, try_publish(t, 4, array![open]), 'phase');
    t.refused(was, try_publish(t, 4, array![empty(0, 5, 1)]), 'phase');
    // Phase 2 starts on day 3 and lasts 30 days, so phase 3 is possible for day 33.
    for day in 3_u32..32 {
        t.miss(day);
    }
    let ended = Entry { phase: ENDED, ..open };
    t.at(31, 0);
    let was = t.print();
    t.refused(was, try_publish(t, 32, array![ended]), 'closing days');
    t.at(32, 0);
    publish(t, 33, array![ended]);
    t.miss(32);
    // Phase 3 lasts one day. A new round needs a higher number and the same owner.
    let was = t.print();
    t.refused(was, try_publish(t, 34, array![ended]), 'phase');
    t.refused(was, try_publish(t, 34, array![Entry { phase: CLOSING, ..open }]), 'phase');
    t.refused(was, try_publish(t, 34, array![open]), 'round');
    t.refused(was, try_publish(t, 34, array![round(0, 6, 3, 2, 800)]), 'owner');
    t.refused(was, try_publish(t, 34, array![empty(0, 5, 1)]), 'owner');
    // With nothing published for the node it empties, even if another node changes.
    let other = empty(1, 0, 3);
    publish(t, 34, array![other]);
    let expected = array![leaf(empty(0, 5, 0)), leaf(other)];
    assert_eq!(t.vault.catalog_root(FIRST_DAY + 34), root_with(expected.span(), 1));
    t.miss(33);
    // Then it can go to another member, with a round above its last.
    let was = t.print();
    t.refused(was, try_publish(t, 35, array![round(0, 5, 2, 1, 900)]), 'round');
    publish(t, 35, array![Entry { payback: 5000, ..round(0, 6, 2, 1, 900) }]);
}

/// The last day of a round is followed by an empty node on its own, however late closes are.
#[test]
fn an_ended_round_empties_itself() {
    let t = setup(small(SHORT));
    t.members(2);
    let open = round(0, 5, 1, 2, 800);
    publish(t, 2, array![open]);
    t.miss(1);
    publish(t, 3, array![Entry { phase: CLOSING, ..open }]);
    for day in 2_u32..32 {
        t.miss(day);
    }
    publish(t, 33, array![Entry { phase: ENDED, ..open }]);
    let ended = t.vault.catalog_root(FIRST_DAY + 33);
    let none = leaf(empty(1, 0, 0));
    let after = root_with(array![leaf(empty(0, 5, 0)), none].span(), 1);
    assert_eq!(t.vault.catalog_root(FIRST_DAY + 34), after);
    t.miss(32);
    t.at(35, 0);
    for root in array![ended, after] {
        assert_eq!(t.vault.day_inputs(MISSED, 0).catalog_root, root);
        t.close(MISSED, t.plan(0, 0));
    }
    assert_eq!(t.vault.catalog_root(FIRST_DAY + 40), after);
}

#[test]
fn a_new_round_may_follow_an_ended_one_at_once() {
    let t = setup(small(SHORT));
    t.members(2);
    let open = round(0, 5, 1, 2, 800);
    publish(t, 2, array![open]);
    t.miss(1);
    publish(t, 3, array![Entry { phase: CLOSING, ..open }]);
    for day in 2_u32..32 {
        t.miss(day);
    }
    publish(t, 33, array![Entry { phase: ENDED, ..open }]);
    t.miss(32);
    publish(t, 34, array![Entry { payback: 1000, ..round(0, 6, 1, 1, 2000) }]);
    let (_, entries) = t.vault.catalog();
    assert_eq!((*entries.at(0).phase, *entries.at(1).phase), (OPEN, NONE));
}

#[feature("safe_dispatcher")]
fn try_replace(t: T, who: felt252, role: u8, slot: u8, next: Seat) -> Result<(), Array<felt252>> {
    t.by(who).safe.replace(role, slot, next)
}

#[test]
fn the_two_others_replace_a_seat_from_the_next_close() {
    let t = setup(small(DAILY));
    let next = Seat { address: account(2009), key: point(90) };
    let replica = Seat { address: account(3009), key: Point { x: 0, y: 0 } };
    let was = t.print();
    t.refused(was, try_replace(t, ANYONE, OPERATOR, 0, next), 'role');
    t.refused(was, try_replace(t, REPLICAS, OPERATOR, 0, next), 'role');
    t.refused(was, try_replace(t, OPERATORS, OPERATOR, 0, next), 'own seat');
    t.refused(was, try_replace(t, OPERATORS + 1, OPERATOR, 3, next), 'seat');
    t.refused(was, try_replace(t, OPERATORS + 1, 2, 0, next), 'seat');
    // Nothing at all, the identity, and the other points with a zero coordinate.
    for (x, y) in array![(0, 0), (0, 1), (0, MODULUS - 1), (5, 0)] {
        let weak = Seat { key: Point { x, y }, ..next };
        t.refused(was, try_replace(t, OPERATORS + 1, OPERATOR, 0, weak), 'key');
    }
    let keyed = Seat { key: point(90), ..replica };
    t.refused(was, try_replace(t, REPLICAS + 1, REPLICA, 0, keyed), 'key');
    // An address that already has a role, or none.
    for taken in array![OPERATORS + 1, REPLICAS, FUNDER, 0] {
        let next = Seat { address: account(taken), ..next };
        t.by(OPERATORS + 1).vault.replace(OPERATOR, 0, next);
        let reason = if taken == 0 {
            'empty role'
        } else {
            'overlapping roles'
        };
        t.refused(was, try_replace(t, OPERATORS + 2, OPERATOR, 0, next), reason);
    }
    // One approval, or two for different seats, change nothing.
    t.by(OPERATORS + 1).vault.replace(OPERATOR, 0, next);
    t.by(OPERATORS + 2).vault.replace(OPERATOR, 0, Seat { key: point(92), ..next });
    t.miss(0);
    assert_eq!(t.vault.seat(OPERATOR, 0).address, account(OPERATORS));
    t.by(OPERATORS + 2).vault.replace(OPERATOR, 0, next);
    t.by(REPLICAS + 1).vault.replace(REPLICA, 0, replica);
    t.by(REPLICAS + 2).vault.replace(REPLICA, 0, replica);
    // Until the next close the old seats count.
    assert_eq!(t.vault.seat(OPERATOR, 0).address, account(OPERATORS));
    t.miss(1);
    assert_eq!(t.vault.seat(OPERATOR, 0).address, next.address);
    assert!(t.vault.seat(OPERATOR, 0).key == next.key);
    assert_eq!(t.vault.seat(REPLICA, 0).address, replica.address);
    let was = t.print();
    t.refused(was, try_attest(t, REPLICAS), 'role');
    t.by(3009).vault.attest(5);
    // Old approvals do not bring the old seat back.
    let old = Seat { address: account(OPERATORS), key: point(50) };
    t.by(OPERATORS + 1).vault.replace(OPERATOR, 0, old);
    t.at(3, 0);
    let close = t.plan(0, 0);
    let statement = t.vault.close_statement(MISSED, close);
    t.by(REPLICAS + 1).vault.attest(statement);
    t.by(REPLICAS + 2).vault.attest(statement);
    t.vault.close_missed(close, proof(statement));
    assert_eq!(t.vault.seat(OPERATOR, 0).address, next.address);
}
#[feature("safe_dispatcher")]
fn try_attest(t: T, who: felt252) -> Result<(), Array<felt252>> {
    t.by(who).safe.attest(5)
}

/// An operator keeps its account and changes only its key. After a freeze this counts at once.
#[test]
fn a_key_alone_can_be_replaced_after_a_freeze() {
    let t = setup(small(DAILY));
    t.freeze();
    let next = Seat { address: account(OPERATORS + 1), key: point(90) };
    t.by(OPERATORS).vault.replace(OPERATOR, 1, next);
    t.by(OPERATORS + 2).vault.replace(OPERATOR, 1, next);
    assert!(t.vault.seat(OPERATOR, 1).key == point(90));
}
