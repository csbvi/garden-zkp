//! Random sequences of calls against a simple ledger of who is owed what.
use core::poseidon::poseidon_hash_span;
use sepolia_asset::protocol::{
    ACCOUNT, Books, Close, Exit, FROZEN, IVaultDispatcherTrait, MISSED, NOTES, SEAL,
};
use sepolia_asset::settings::{DAILY, Settings};
use crate::support::{
    ANYONE, FUNDER, GUARDIAN, IStandInAssetDispatcherTrait, Steps, T, proof, setup, small,
};

#[derive(Drop)]
struct Draw {
    seed: felt252,
    count: felt252,
}
#[generate_trait]
impl Draws of DrawsTrait {
    /// A number below `limit`.
    fn next(ref self: Draw, limit: u64) -> u64 {
        self.count += 1;
        let word: u256 = poseidon_hash_span(array![self.seed, self.count].span()).into();
        (word % limit.into()).try_into().unwrap()
    }
}

/// The sum in the custody rule of the specification.
fn owed(books: Books) -> u256 {
    (books.waiting
        + books.returned
        + books.funding
        + books.corrections
        + books.total
        - books.paid_out
        + books.tickets)
        .into()
}
fn check(t: T, expected: Books, gifts: u256) {
    let custody = t.vault.custody();
    let books = custody.books;
    assert_eq!(books.waiting, expected.waiting);
    assert_eq!(books.returned, expected.returned);
    assert_eq!(books.funding, expected.funding);
    assert_eq!(books.corrections, expected.corrections);
    assert_eq!(books.total, expected.total);
    assert_eq!(books.paid_out, expected.paid_out);
    assert_eq!(books.tickets, expected.tickets);
    assert_eq!((t.held(), custody.surplus), (owed(expected) + gifts, gifts));
}

#[test]
#[fuzzer(runs: 12)]
fn tokens_held_always_follow_the_custody_rule(seed: felt252) {
    let t = setup(Settings { note_depth: 7, ..small(DAILY) });
    let mut draw = Draw { seed, count: 0 };
    let mut books = Books {
        waiting: 0, returned: 0, funding: 0, corrections: 0, total: 0, paid_out: 0, tickets: 0,
    };
    let mut gifts = 0;
    let mut marker = 5_000;
    let mut deposits: Array<(u64, u64)> = array![];
    let mut returned: Array<(u64, u64)> = array![];
    // Closed days without a decision, decided days, and waiting corrections.
    let mut day = 0;
    let mut decided = 0;
    let mut settled = 0;
    while day < 6 {
        for _ in 0..3 + draw.next(5) {
            marker += 1;
            let amount = 1 + draw.next(400_000);
            let pick = draw.next(8);
            t.at(day, 3600);
            if pick < 2 && deposits.len() < 3 {
                let amount = amount + 100_000;
                deposits.append((t.deposit(amount), amount));
                books.waiting += amount;
            } else if pick == 2 {
                t.fund(amount);
                books.funding += amount;
            } else if pick == 3 && amount <= books.tickets {
                t.collect(marker, amount);
                books.tickets -= amount;
            } else if pick == 4 && amount <= books.total - books.paid_out {
                let exit = t.leave(NOTES, marker, amount, t.time(day, 3600));
                t.exit(Exit { remainder_root: draw.next(2).into() * marker, ..exit });
                books.paid_out += amount;
            } else if pick == 5 {
                if let Some((number, amount)) = returned.pop_front() {
                    t.by(ANYONE).vault.refund(number);
                    books.returned -= amount;
                }
            } else if pick == 6 {
                t.token.mint(t.vault.contract_address, amount.into());
                gifts += amount.into();
            } else if pick == 7 {
                t.by(GUARDIAN).vault.pause();
                t.by(GUARDIAN).vault.resume();
            }
            check(t, books, gifts);
        }
        // Sometimes a decision for the last closed day, and a correction of a settled one.
        let (head, next) = t.vault.decision_queue();
        if decided < day && next == head && draw.next(2) == 0 {
            t.decide(decided, 555);
            decided += 1;
        }
        let (_, next) = t.vault.decision_queue();
        if settled > 0 && next - head < 2 && draw.next(2) == 0 {
            let amount = 1 + draw.next(1_000);
            t.correct(0, amount, 600 + marker);
            books.corrections += amount;
            check(t, books, gifts);
        }
        // Close, with any mask of returned deposits and any part of the total as tickets.
        let (head, next) = t.vault.decision_queue();
        let mut corrections = 0;
        for number in head..next {
            corrections += t.vault.decision(number).amount;
        }
        let missed = draw.next(2) == 0;
        if missed {
            t.at(day + 1, 0);
        } else {
            t.lock(day, 9);
            t.at(day, DAILY.challenge_end);
        }
        let mut mask = 0;
        let mut bit = 1;
        let mut credited = 0;
        for (number, amount) in deposits {
            books.waiting -= amount;
            if draw.next(3) == 0 {
                mask += bit;
                returned.append((number, amount));
                books.returned += amount;
            } else {
                credited += amount;
            }
            bit *= 2;
        }
        deposits = array![];
        let all = books.total + credited + books.funding + corrections;
        let tickets = draw.next(all - books.paid_out + 1);
        let plan = t.plan(next - head, 0);
        let close = Close {
            returned: mask, tickets_issued: tickets, next_total: all - tickets, ..plan,
        };
        t.close(if missed {
            MISSED
        } else {
            SEAL
        }, close);
        books.funding = 0;
        books.corrections -= corrections;
        books.total = all - tickets;
        books.tickets += tickets;
        settled = decided;
        check(t, books, gifts);
        day += 1;
    }
    // One more funded day, then the freeze and everyone leaves in full.
    let amount = 100_000 + draw.next(100_000);
    let number = t.at(day, 0).deposit(amount);
    t.fund(8);
    books.funding += 8;
    t.freeze();
    assert_eq!(t.vault.status().mode, FROZEN);
    t.by(ANYONE).vault.refund(number);
    while let Some((number, amount)) = returned.pop_front() {
        t.vault.refund(number);
        books.returned -= amount;
    }
    check(t, books, gifts);
    if draw.next(2) == 0 {
        let number = t.decide(day, 555);
        let statement = t.award_statement(number, 0, 8, 81, 82);
        t.agree(statement);
        t.vault.award(number, 81, 82, proof(statement));
        books.total += 8;
        books.funding = 0;
    } else {
        t.at(day + 8, 0).by(FUNDER).vault.refund_funding();
        books.funding = 0;
    }
    check(t, books, gifts);
    if books.tickets > 0 {
        t.collect(1, books.tickets);
        books.tickets = 0;
    }
    let rest = books.total - books.paid_out;
    if rest > 0 {
        t.exit(t.leave(ACCOUNT, 2, rest, t.time(day, 0)));
        books.paid_out += rest;
    }
    check(t, books, gifts);
    assert_eq!(t.held(), gifts);
}
