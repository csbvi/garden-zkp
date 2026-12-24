//! The model's story, replayed on the full profile. Each proof carries the model's statement, so
//! a call is accepted only when the vault builds the same words. scripts/vectors.py writes the
//! data file.
use sepolia_asset::catalog::{Entry, duration};
use sepolia_asset::hashing::chain;
use sepolia_asset::protocol::{
    Close, Exit, IVaultDispatcherTrait, KEYS, Keys, MISSED, NOTES, Point, Roles, SEAL, Seat,
};
use sepolia_asset::settings::FULL;
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{start_cheat_block_timestamp_global, store};
use starknet::ContractAddress;
use crate::support::{ANYONE, CATALOG, FIRST_DAY, FUNDER, PAYER, Steps, T, proof, roles, setup_at};

const HOUR: u64 = 3600;

fn take<S, +Serde<S>>(ref rows: Span<felt252>) -> S {
    Serde::deserialize(ref rows).unwrap()
}

#[test]
fn the_vault_follows_the_model_from_empty_to_the_last_exit() {
    let data = read_txt(@FileTrait::new("tests/story.txt"));
    let mut rows = data.span();
    let (vault, asset) = take(ref rows);
    let t = setup_at(vault, asset, FULL, roles());
    for _ in 0..take::<u32>(ref rows) {
        let code: u8 = take(ref rows);
        // The oldest open day, which every step before the freeze belongs to.
        let day = t.vault.status().day - FIRST_DAY;
        if code == 1 {
            let (index, subject, epoch): (u32, u256, u32) = take(ref rows);
            let keys: Keys = take(ref rows);
            let proof = proof(take(ref rows));
            t.at(day, 8 * HOUR);
            if epoch == 1 {
                assert_eq!(t.by(CATALOG).vault.enrol(subject, keys, proof), index);
            } else {
                t.by(ANYONE).vault.change_keys(index, keys, proof);
            }
        } else if code == 2 {
            close(t, ref rows, day);
        } else if code == 3 {
            let (root, marker, amount): (u256, u256, u64) = take(ref rows);
            let to: ContractAddress = take(ref rows);
            t.by(ANYONE).vault.collect(root, marker, amount, to, proof(take(ref rows)));
        } else if code == 4 {
            let exit: Exit = take(ref rows);
            // The forced request was signed an hour before it is sent.
            if exit.source != 3 {
                start_cheat_block_timestamp_global(exit.clock);
            }
            t.by(ANYONE).vault.exit(exit, proof(take(ref rows)));
        } else if code == 5 {
            let (number, scored, correction): (u32, u32, u64) = take(ref rows);
            let (score_root, batch, bulletin): (u256, u256, u256) = take(ref rows);
            let statement = take(ref rows);
            if correction == 0 {
                assert_eq!(t.decide(scored - FIRST_DAY, score_root), number);
            }
            t.agree(statement);
            t.vault.award(number, batch, bulletin, proof(statement));
        } else if code == 6 {
            let (scored, amount, score_root): (u32, u64, u256) = take(ref rows);
            t.at(day, 10 * HOUR).correct(scored - FIRST_DAY, amount, score_root);
        } else {
            assert_eq!(code, 7);
            t.at(day, 12 * HOUR).fund(take(ref rows));
            t.freeze();
        }
        let status = t.vault.status();
        let (note_root, _) = t.vault.note_tree();
        let books = t.books();
        assert_eq!((status.ledger_root, note_root, t.vault.key_root()), take(ref rows));
        assert_eq!((books.total, books.paid_out, status.sequence), take(ref rows));
    }
    assert!(rows.is_empty());
}

fn close(t: T, ref rows: Span<felt252>, day: u32) {
    let (kind, date, funding): (u8, u32, u64) = take(ref rows);
    assert_eq!(date, FIRST_DAY + day);
    t.at(day, 12 * HOUR);
    for (amount, target) in take::<Array<(u64, u256)>>(ref rows) {
        t.by(PAYER).vault.deposit(amount, target);
    }
    if funding != 0 {
        t.by(FUNDER).vault.fund_day(date, funding);
    }
    for (number, scored, kind, score_root) in take::<Array<(u32, u32, u8, u256)>>(ref rows) {
        // A correction joined the queue when it was funded.
        if kind == 0 {
            assert_eq!(t.decide(scored - FIRST_DAY, score_root), number);
        }
    }
    if day == 1 {
        // The round of day 2. Member 0 owns the node and member 1 seeds it.
        let entries = array![round(0, 1, 1, 2, 1500)];
        t.by(CATALOG).vault.publish_catalog(date + 1, entries.span());
    }
    let (catalog_root, inbox_root): (u256, u256) = take(ref rows);
    assert_eq!(t.vault.catalog_root(date), catalog_root);
    let close: Close = take(ref rows);
    let statement = take(ref rows);
    if kind == SEAL {
        t.lock(day, inbox_root);
    }
    t.agree(statement);
    if kind == SEAL {
        t.at(day, FULL.clock.challenge_end).vault.seal(close, proof(statement));
    } else {
        t.at(day + 1, 0).vault.close_missed(close, proof(statement));
    }
}
fn round(node: u8, owner: u8, round: u32, seeder: u8, fee: u16) -> Entry {
    let duration = duration(fee);
    Entry { node, owner, round, seeder, fee, payback: 2000, duration, release: 0, phase: 1 }
}

/// The state on which the model proves every rejection reason, on day 3 before its lock. Real
/// calls lead there. Only the key and note roots are planted, because the vectors leave out the
/// keys and batches of the days before. Returns the rest of the data.
fn before_the_rejections() -> (T, Span<felt252>) {
    let data = read_txt(@FileTrait::new("tests/rejections.txt"));
    let mut rows = data.span();
    let (vault, asset) = take(ref rows);
    let base = roles();
    let mut operators = array![];
    for seat in base.operators {
        operators.append(Seat { address: *seat.address, key: take(ref rows) });
    }
    let t = setup_at(vault, asset, FULL, Roles { operators: operators.span(), ..base });
    let (subject, view): (u256, Point) = take(ref rows);
    let (spent, ledger_root): (u256, u256) = take(ref rows);
    let (key_root, note_root): (u256, u256) = take(ref rows);
    for _ in 0_u8..4 {
        t.deposit(500_000_000);
    }
    t.fund(40_000_000);
    t.members(4);
    t.fund(80_000_000);
    t.miss(1);
    let second = Entry { payback: 3500, ..round(1, 3, 4, 4, 800) };
    let entries = array![round(0, 1, 1, 2, 1500), second];
    t.by(CATALOG).vault.publish_catalog(FIRST_DAY + 3, entries.span());
    t.at(3, 0).close(MISSED, Close { next_ledger_root: ledger_root, ..t.plan(0, 0) });
    // Member 1 collects, and member 4 joins.
    let markers = array![spent, 0, 0, 0, 0, 0, 0, 0].span();
    let commitments = array![0, 0, 0, 0, 0, 0, 0, 0].span();
    t.exit(Exit { markers, commitments, ..t.leave(NOTES, spent, take(ref rows), t.time(3, 0)) });
    let keys = Keys { spend: Point { x: 1, y: 2 }, view, recovery: 3 };
    let words = array![
        4, subject, 1, keys.spend.x, keys.spend.y, keys.view.x, keys.view.y, keys.recovery,
    ];
    let leaf = chain('KEY', words.span());
    let proof = proof(t.statement(KEYS, array![4, 0, leaf, subject, 1].span()));
    t.by(CATALOG).vault.enrol(subject, keys, proof);
    plant(t, selector!("key_root"), key_root);
    plant(t, selector!("note_root"), note_root);
    (t, rows)
}
fn plant(t: T, place: felt252, value: u256) {
    store(t.vault.contract_address, place, array![value.low.into(), value.high.into()].span());
}

/// The proof decides why an order is rejected. The vault sees the markers, tickets and roots.
#[test]
#[test_case(0)]
#[test_case(1)]
#[test_case(2)]
#[test_case(3)]
#[test_case(4)]
#[test_case(5)]
#[test_case(6)]
#[test_case(7)]
#[test_case(8)]
#[test_case(9)]
#[test_case(10)]
#[test_case(11)]
#[test_case(12)]
#[test_case(13)]
#[test_case(14)]
fn a_close_with_rejected_orders_matches_the_model(place: u32) {
    let (t, mut rows) = before_the_rejections();
    let _challenge: (u256, u256) = take(ref rows);
    assert_eq!(take::<u32>(ref rows), 15);
    for _ in 0..place {
        let size: u32 = take(ref rows);
        rows = rows.slice(size, rows.len() - size);
    }
    let _size: u32 = take(ref rows);
    close(t, ref rows, 3);
    assert_eq!(t.vault.status().sequence, 4);
}

#[test]
fn a_challenge_matches_the_model() {
    let (t, mut rows) = before_the_rejections();
    let (inbox_root, statement): (u256, u256) = take(ref rows);
    t.lock(3, inbox_root);
    t.by(ANYONE).vault.challenge(proof(statement));
    assert!(t.vault.status().cancelled);
}
