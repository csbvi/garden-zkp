use super::*;
use Action::*;

fn seeded(payback: u16) -> Ledger {
    let mut l = Ledger::new(payback).unwrap();
    l.offer(1, 1, 4, 1500, 1).unwrap();
    l.offer(2, 2, 5, 800, 1).unwrap();
    l.deposit(1, 1, 1000).unwrap();
    l.import(1).unwrap();
    l.deposit(2, 2, 1000).unwrap();
    l.import(2).unwrap();
    assert_eq!(
        l.close(0, None, &[order(1, 1, 1, Seed, 100)]).unwrap(),
        [Ok(())]
    );
    l
}

fn order(id: u32, who: u32, round: u32, action: Action, amount: u64) -> Order {
    Order {
        id,
        who,
        epoch: 0,
        round,
        action,
        amount,
        expires: u32::MAX,
        minimum: 0,
    }
}

#[test]
fn fee_sweep_and_wide_products() {
    let terms: Vec<_> = (800..=2000).map(|b| duration(b).unwrap()).collect();
    assert!(terms.windows(2).all(|p| p[0] >= p[1]));
    assert_eq!(terms.iter().collect::<BTreeSet<_>>().len(), 676);
    assert_eq!(
        [terms[0], terms[200], terms[700], terms[1200]],
        [800, 688, 406, 125]
    );
    for fee in [799, 2001] {
        assert_eq!(duration(fee), Err("fee"));
    }
    assert_eq!(ratio(u64::MAX, u64::MAX, u64::MAX), Ok(u64::MAX));
    assert_eq!(ratio(u64::MAX, u64::MAX, 1), Err("overflow"));
    assert_eq!(ratio(1, 1, 0), Err("denominator"));
    let mut l = Ledger::new(2000).unwrap();
    l.deposit(1, 1, u64::MAX).unwrap();
    let before = l.clone();
    assert_eq!(l.deposit(2, 1, 1), Err("overflow"));
    assert_eq!(l, before);
}

#[test]
fn opening_limits_ordered_rejections_and_immutable_rounds() {
    let mut l = seeded(2000);
    let send = order(2, 1, 1, Transfer(Some(2)), 70);
    let mut expired = order(7, 2, 1, Enter, 100);
    expired.expires = 0;
    let mut limited = order(8, 2, 1, Enter, 100);
    limited.minimum = 86;
    assert_eq!(
        l.close(
            1,
            None,
            &[
                send,
                order(3, 1, 1, Redeem, 31),
                order(4, 2, 1, Redeem, 1),
                order(5, 2, 1, Transfer(None), 1),
                order(6, 2, 2, Enter, 100),
                expired,
                limited,
                order(9, 2, 1, Enter, 1)
            ]
        )
        .unwrap(),
        [
            Ok(()),
            Err("lp"),
            Err("lp"),
            Err("acceptance"),
            Err("unseeded"),
            Err("expired"),
            Err("minimum"),
            Err("lot")
        ]
    );
    assert_eq!(l.position(1, 1), 30);
    assert_eq!(l.position(1, 2), 70);
    assert_eq!(l.offer(1, 3, 4, 800, 1), Err("live"));
    assert_eq!(
        l.close(2, None, &[send, order(10, 1, 1, Seed, 100)])
            .unwrap(),
        [Err("replay"), Err("seed")]
    );
    l.stop(1).unwrap();
    assert_eq!(l.retire(1), Err("encumbered"));
    assert_eq!(
        l.close(
            3,
            None,
            &[
                order(11, 1, 1, Enter, 100),
                order(12, 1, 1, Redeem, 30),
                order(13, 2, 1, Redeem, 70)
            ]
        )
        .unwrap(),
        [Err("closed"), Ok(()), Ok(())]
    );
    l.retire(1).unwrap();
    assert_eq!(l.offer(1, 1, 4, 800, 1), Err("round"));
    l.offer(1, 3, 4, 1000, 1).unwrap();
}

#[test]
fn pending_zero_dust_and_separate_corrections() {
    let mut l = seeded(2500);
    l.fund(10, 1, 101).unwrap();
    l.close(1, Some(10), &[]).unwrap();
    assert_eq!(l.settle(1, &[(1, 0)]), Err("population"));
    assert_eq!(l.custody().unwrap().pending, 101);
    l.settle(1, &[(1, 0), (2, 0)]).unwrap();
    assert_eq!(l.settle(1, &[(1, 0), (2, 0)]), Err("settled"));
    assert_eq!(l.custody().unwrap().carry, 101);
    l.close(2, None, &[]).unwrap();
    assert_eq!(l.custody().unwrap().carry, 0);
    l.settle(2, &[(1, 1), (2, 1)]).unwrap();
    assert_eq!(l.custody().unwrap().carry, 1);
    assert_eq!(l.award(2, 1, Source::Owner, 4, None).unwrap().amount, 38);
    assert_eq!(l.award(2, 2, Source::Owner, 5, None).unwrap().amount, 50);
    l.adjustment(11, 2, 77, 10000).unwrap();
    l.correct(2, 77, 11, &[(1, 1), (2, 0)]).unwrap();
    assert_eq!(
        l.award(2, 1, Source::Payback, 1, Some(77)).unwrap().amount,
        2500
    );
    assert_eq!(
        l.award(2, 1, Source::Owner, 4, Some(77)).unwrap().amount,
        7500
    );
    l.adjustment(12, 2, 78, 10000).unwrap();
    let before = l.clone();
    assert_eq!(l.correct(2, 77, 12, &[(1, 1), (2, 0)]), Err("adjustment"));
    assert_eq!(l.correct(2, 78, 11, &[(1, 1), (2, 0)]), Err("funding"));
    assert_eq!(l, before);
}

#[test]
fn stable_beneficiary_partial_replay_and_fresh_reinvestment() {
    let mut l = seeded(2000);
    l.fund(3, 1, 10000).unwrap();
    l.close(1, Some(3), &[order(2, 1, 1, Transfer(Some(2)), 100)])
        .unwrap();
    l.rotate(1).unwrap();
    l.settle(1, &[(1, 1), (2, 0)]).unwrap();
    let g = l.award(1, 1, Source::Payback, 1, None).unwrap();
    assert_eq!(g.amount, 2000);
    for day in 2..202 {
        l.close(day, None, &[]).unwrap();
    }
    let clock = 202 * DAY;
    assert_eq!(l.claim(3, 0, g.id, 1, clock), Err("epoch"));
    assert_eq!(l.claim(3, 1, g.id, 0, clock), Err("due"));
    assert_eq!(l.claim(3, 1, g.id, 1000, clock), Err("due"));
    l.claim(3, 1, g.id, 500, clock).unwrap();
    let before = l.clone();
    l.claim(3, 1, g.id, 500, clock).unwrap();
    assert_eq!(l, before);
    assert_eq!(l.claim(3, 1, g.id, 501, clock), Err("replay"));
    let mut back = order(4, 1, 1, Enter, 500);
    back.epoch = 1;
    assert_eq!(l.close(202, None, &[back]).unwrap(), [Ok(())]);
    assert_eq!(l.position(1, 1), 425);
    assert_eq!(l.award(202, 1, Source::Fee, 2, None).unwrap().amount, 75);
}

fn check_history(events: &[Order]) -> Result<()> {
    let mut l = seeded(2000);
    for (offset, o) in events.iter().enumerate() {
        let day = offset as u32 + 1;
        let mut fork = l.clone();
        let result = l.close(day, None, &[*o, *o])?;
        if result != fork.close(day, None, &[*o, *o])? || l != fork {
            return Err("fork");
        }
        if result[0].is_ok() && result[1] != Err("replay") {
            return Err("replay");
        }
        if l.close(day, None, &[]) != Err("day") || l != fork {
            return Err("rollback");
        }
        if l.custody()?.ledger != 2000 {
            return Err("balance");
        }
        if matches!(day, 10 | 20 | 30 | 40) {
            let bytes = serde_json::to_vec(&events[..=offset]).unwrap();
            drop(l);
            l = seeded(2000);
            let journal: Vec<Order> = serde_json::from_slice(&bytes).unwrap();
            for (j, event) in journal.into_iter().enumerate() {
                l.close(j as u32 + 1, None, &[event, event])?;
            }
            if l != fork {
                return Err("restart");
            }
        }
    }
    Ok(())
}

#[test]
fn randomized_history_restarts_replays_and_overflow() {
    for seed in 1..=32u64 {
        let mut x = seed;
        let mut events = vec![];
        for day in 1..=40 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let action = match x % 3 {
                0 => Enter,
                1 => Redeem,
                _ => Transfer(Some(2)),
            };
            events.push(order(day + 1, 1, 1, action, (x >> 16) % 101));
        }
        if let Err(reason) = check_history(&events) {
            // Delete one operation at a time while preserving the same failure.
            let mut i = 0;
            while i < events.len() {
                let mut shorter = events.clone();
                shorter.remove(i);
                if check_history(&shorter) == Err(reason) {
                    events = shorter;
                    i = 0;
                } else {
                    i += 1;
                }
            }
            panic!("seed {seed}, {reason}, reduced history {events:?}");
        }
    }
}

#[test]
fn directed_funding_and_score_order() {
    let mut l = seeded(2000);
    l.fund(3, 1, 1000).unwrap();
    assert_eq!(l.close(1, None, &[]), Err("unimported"));
    l.close(1, Some(3), &[]).unwrap();
    let after = l.clone();
    l.fund(3, 1, 1000).unwrap();
    assert_eq!(l.fund(3, 1, 999), Err("receipt"));
    assert_eq!(l.settle(1, &[(2, 100), (1, 100)]), Err("population"));
    assert_eq!(l, after);
    l.settle(1, &[(1, 100), (2, 100)]).unwrap();
    l.adjustment(4, 1, 77, 10).unwrap();
    assert_eq!(l.close(2, Some(4), &[]), Err("funding"));
    assert_eq!(l.correct(1, 11, 4, &[(1, 0), (2, 1)]), Err("funding"));
    assert_eq!(l.correct(0, 77, 4, &[(1, 0), (2, 1)]), Err("unsettled"));
    l.correct(1, 77, 4, &[(1, 0), (2, 1)]).unwrap();
}

#[test]
fn frozen_ticket_and_unimported_refund() {
    let mut l = seeded(2000);
    l.deposit(3, 1, 40).unwrap();
    l.ticket(7, 1, 0, 22, 10).unwrap();
    l.freeze().unwrap();
    l.rotate(1).unwrap();
    let before = l.clone();
    assert_eq!(l.collect(1, 7, 0, 22), Err("epoch"));
    assert_eq!(l.collect(1, 7, 1, 33), Err("destination"));
    assert_eq!(l.refund(3, 1, 0), Err("epoch"));
    assert_eq!(l.refund(3, 2, 0), Err("depositor"));
    assert_eq!(l, before);
    l.collect(1, 7, 1, 22).unwrap();
    l.refund(3, 1, 1).unwrap();
    assert_eq!(l.refund(3, 1, 1), Err("deposit"));
    assert_eq!(l.collect(1, 7, 1, 22), Err("ticket"));
    assert_eq!(l.import(3), Err("frozen"));
    assert_eq!(l.custody().unwrap().actual, 1990);
}

#[test]
fn three_way_split_and_separate_clocks() {
    let mut l = Ledger::new(2000).unwrap();
    l.offer(1, 1, 4, 800, 1).unwrap();
    l.deposit(1, 1, 3).unwrap();
    l.import(1).unwrap();
    l.close(0, None, &[order(1, 1, 1, Seed, 3)]).unwrap();
    l.close(
        1,
        None,
        &[
            order(2, 1, 1, Transfer(Some(2)), 1),
            order(3, 1, 1, Transfer(Some(3)), 1),
        ],
    )
    .unwrap();
    l.fund(2, 2, 50).unwrap();
    l.close(2, Some(2), &[]).unwrap();
    l.settle(2, &[(1, 1)]).unwrap();
    for who in 1..=3 {
        assert_eq!(l.award(2, 1, Source::Payback, who, None).unwrap().amount, 3);
    }
    assert_eq!(l.custody().unwrap().residue, 1);
    let first = Grant {
        id: [0; 32],
        who: 1,
        close: 0,
        days: 800,
        amount: 800,
        paid: 0,
    };
    let second = Grant {
        close: 400 * DAY,
        ..first
    };
    assert_eq!(
        first.vested(second.close).unwrap() + second.vested(second.close).unwrap(),
        400
    );
}

#[test]
fn fragmentation_and_owner_backing() {
    let mut l = seeded(2000);
    l.deposit(3, 4, 100).unwrap();
    l.import(3).unwrap();
    let mut unsplit = l.clone();
    unsplit
        .close(1, None, &[order(10, 4, 1, Enter, 100)])
        .unwrap();
    assert_eq!(unsplit.position(1, 4), 85);
    let slots: Vec<_> = (10..15).map(|id| order(id, 4, 1, Enter, 10)).collect();
    l.close(1, None, &slots).unwrap();
    assert_eq!(l.position(1, 4), 45);
    assert_eq!(l.award(1, 1, Source::Fee, 1, None).unwrap().amount, 5);
    assert!(l.award(1, 1, Source::Fee, 4, None).is_none());
}

#[test]
fn funding_cannot_target_an_unknown_opening() {
    let mut l = seeded(2000);
    let before = l.clone();
    assert_eq!(l.fund(3, 2, 1000), Err("day"));
    assert_eq!(l, before);
}

#[test]
fn terminal_snapshot_precedes_principal_exit() {
    let mut l = seeded(2000);
    l.fund(3, 1, 600).unwrap();
    l.fund(4, 1, 400).unwrap();
    l.freeze().unwrap();
    let c = l.custody().unwrap();
    assert_eq!((c.funding, c.pending), (0, 1000));
    l.exit(2, 1, 0, Some(1), 100).unwrap();
    assert_eq!(l.position(1, 1), 0);
    let scores = [(1, 100), (2, 0)];
    l.settle(1, &scores).unwrap();
    let g = l.award(1, 1, Source::Payback, 1, None).unwrap();
    assert_eq!((g.amount, g.close), (200, 2 * DAY));
    let after = l.clone();
    assert_eq!(l.settle(1, &scores), Err("settled"));
    assert_eq!(l, after);
    l.claim(3, 0, g.id, 200, 408 * DAY).unwrap();
    assert_eq!(l.custody().unwrap().actual, 2700);
}

#[test]
fn eligibility_survives_retirement_and_supports_no_offer() {
    let mut l = seeded(2000);
    l.stop(1).unwrap();
    l.close(1, None, &[order(2, 1, 1, Redeem, 100)]).unwrap();
    l.retire(1).unwrap();
    l.register(3, 6).unwrap();
    l.fund(3, 2, 1600).unwrap();
    assert_eq!(l.register(4, 7), Err("locked"));
    assert_eq!(l.offer(1, 5, 4, 800, 1), Err("locked"));
    l.close(2, Some(3), &[]).unwrap();
    assert_eq!(l.offer(1, 5, 8, 800, 1), Err("owner"));
    l.offer(1, 5, 4, 1500, 1).unwrap();
    assert_eq!(l.settle(2, &[(2, 0)]), Err("population"));
    l.settle(2, &[(1, 1), (2, 0), (3, 1)]).unwrap();
    for (node, owner) in [(1, 4), (3, 6)] {
        let g = l.owner_award(2, node, None).unwrap();
        assert_eq!((g.who, g.amount, g.days), (owner, 800, 800));
        assert_eq!(g.vested(403 * DAY).unwrap(), 400);
    }
    assert_eq!(l.custody().unwrap().unpaid, 1600);
}
