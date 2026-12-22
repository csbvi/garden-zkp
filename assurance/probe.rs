//! Observe the model through public operations only. Expectations live in Python.
use std::collections::BTreeSet;
use std::time::Instant;
use vault_model::{duration, Action::*, Grant, Ledger, Order, Result, Source, DAY};

fn order(id: u32, who: u32, action: vault_model::Action, amount: u64) -> Order {
    Order {
        id,
        who,
        action,
        amount,
        epoch: 0,
        round: 1,
        expires: u32::MAX,
        minimum: 0,
    }
}

fn seeded(seed: u64, policy: u16) -> Result<Ledger> {
    let mut ledger = Ledger::new(policy)?;
    ledger.offer(1, 1, 4, 1500, 1)?;
    ledger.deposit(1, 1, seed + 100)?;
    ledger.import(1)?;
    ledger.deposit(2, 2, 200)?;
    ledger.import(2)?;
    ledger.close(0, None, &[order(1, 1, Seed, seed)])?[0]?;
    Ok(ledger)
}

fn fee_cases() -> Result<()> {
    let mut base = seeded(100, 2000)?;
    let mut reverse = base.clone();
    let mut entries = [order(2, 1, Enter, 100), order(3, 2, Enter, 200)];
    for (ledger, flip) in [(&mut base, false), (&mut reverse, true)] {
        if flip {
            entries.reverse()
        }
        for accepted in ledger.close(1, None, &entries)? {
            accepted?
        }
    }
    assert_eq!(base, reverse);
    println!(
        "returning {} {} {}",
        base.award(1, 1, Source::Fee, 1, None).unwrap().amount,
        base.position(1, 1),
        base.position(1, 2)
    );
    let mut split = seeded(100, 2000)?;
    let entries: Vec<_> = (2..7).map(|i| order(i, 2, Enter, 10)).collect();
    for accepted in split.close(1, None, &entries)? {
        accepted?
    }
    println!(
        "fragment {} {} {}",
        split.award(1, 1, Source::Fee, 1, None).unwrap().amount,
        split.position(1, 1),
        split.position(1, 2)
    );
    let mut empty = Ledger::new(2000)?;
    empty.register(2, 5)?;
    empty.offer(1, 1, 4, 1500, 1)?;
    empty.deposit(1, 1, 300)?;
    empty.import(1)?;
    empty.fund(2, 0, 10000)?;
    let slots = empty.close(
        0,
        Some(2),
        &[
            order(1, 1, Enter, 100),
            order(2, 1, Seed, 100),
            order(3, 1, Seed, 100),
            order(4, 1, Enter, 100),
        ],
    )?;
    assert_eq!(
        slots,
        [Err("unseeded"), Ok(()), Err("seed"), Err("unseeded")]
    );
    empty.settle(0, &[(1, 0), (2, 1)])?;
    let owner = empty.owner_award(0, 2, None).unwrap();
    println!("empty {} {}", owner.amount, owner.days);
    Ok(())
}

fn opening_limits() -> Result<()> {
    let mut l = seeded(100, 2000)?;
    let orders = [
        order(2, 1, Transfer(Some(2)), 70),
        order(3, 1, Redeem, 31),
        order(4, 2, Redeem, 1),
        order(5, 1, Transfer(None), 30),
        order(6, 1, Redeem, 30),
    ];
    assert_eq!(
        l.close(1, None, &orders)?,
        [Ok(()), Err("lp"), Err("lp"), Err("acceptance"), Ok(())]
    );
    println!(
        "positions {} {} {}",
        l.position(1, 1),
        l.position(1, 2),
        l.available(1)
    );
    Ok(())
}

fn awards() -> Result<()> {
    let mut l = seeded(300, 2000)?;
    l.register(2, 5)?;
    l.fund(3, 1, 10000)?;
    l.close(1, Some(3), &[])?;
    l.settle(1, &[(1, 1), (2, 1)])?;
    let a = l.owner_award(1, 1, None).unwrap().amount
        + l.award(1, 1, Source::Payback, 1, None).unwrap().amount;
    println!("gross {a} {}", l.owner_award(1, 2, None).unwrap().amount);
    let mut alt = seeded(100, 2500)?;
    assert!(alt.offer(1, 2, 4, 800, 1).is_err());
    alt.fund(3, 1, 10000)?;
    alt.close(1, Some(3), &[])?;
    alt.settle(1, &[(1, 1)])?;
    println!(
        "alternative {} {}",
        alt.owner_award(1, 1, None).unwrap().amount,
        alt.award(1, 1, Source::Payback, 1, None).unwrap().amount
    );

    l.fund(4, 2, 11)?;
    l.close(2, Some(4), &[])?;
    let snapshot = l.clone();
    assert!(l.settle(2, &[(1, 1)]).is_err());
    assert_eq!(l, snapshot);
    l.settle(2, &[(1, 0), (2, 0)])?;
    let zero = l.custody()?.carry;
    assert!(l.settle(2, &[(1, 1), (2, 1)]).is_err());
    l.close(3, None, &[])?;
    l.settle(3, &[(1, 1), (2, 1)])?;
    let residue = l.custody()?.carry;
    l.close(4, None, &[])?;
    l.settle(4, &[(1, 1), (2, 0)])?;
    println!("carry {zero} {residue} {}", l.custody()?.carry);
    for accepted in l.close(
        5,
        None,
        &[
            order(2, 1, Transfer(Some(2)), 100),
            order(3, 1, Transfer(Some(3)), 100),
        ],
    )? {
        accepted?
    }
    l.fund(5, 6, 50)?;
    l.close(6, Some(5), &[])?;
    l.settle(6, &[(1, 1), (2, 0)])?;
    print!("dust");
    for who in 1..=3 {
        print!(
            " {}",
            l.award(6, 1, Source::Payback, who, None).unwrap().amount
        );
    }
    println!(" {}", l.custody()?.residue);
    Ok(())
}

fn vesting() -> Result<()> {
    let mut l = seeded(340000, 2000)?;
    l.close(1, None, &[order(2, 1, Transfer(Some(3)), 85000)])?[0]?;
    l.fund(3, 2, 1000000)?;
    l.close(2, Some(3), &[order(3, 3, Transfer(Some(2)), 85000)])?[0]?;
    l.rotate(3)?;
    l.freeze()?;
    l.settle(2, &[(1, 1)])?;
    let grant = l.award(2, 1, Source::Payback, 3, None).unwrap();
    print!("after_transfer");
    for days in [0, 1, 121, 122, 122, 203, 406] {
        print!(" {}", grant.vested((3 + days) * DAY)?);
    }
    println!();
    let first = Grant {
        id: [1; 32],
        who: 1,
        amount: 800,
        paid: 0,
        close: 0,
        days: 800,
    };
    let next = Grant {
        id: [2; 32],
        close: 400 * DAY,
        ..first
    };
    println!(
        "clocks {} {}",
        first.vested(next.close)?,
        next.vested(next.close)?
    );
    Ok(())
}

fn halted() -> Result<()> {
    let mut l = Ledger::new(2000)?;
    l.deposit(1, 1, 111)?;
    l.import(1)?;
    l.ticket(2, 1, 0, 9, 11)?;
    l.reconcile(115)?;
    assert_eq!(l.reconcile(114), Err("deficit"));
    let before = l.clone();
    assert!(l.deposit(3, 1, 1).is_err());
    assert!(l.close(0, None, &[]).is_err());
    assert!(l.collect(1, 2, 0, 9).is_err());
    assert_eq!(before, l);
    let c = l.custody()?;
    println!(
        "halt {} {} {} {}",
        c.tickets, c.quarantine, c.ledger, c.actual
    );
    Ok(())
}

// The caller schedules completions. Delay some decisions and suspend processing
// for ten days, while retaining every unpaid grant and rotating authority.
fn history(slots: u32) -> Result<()> {
    let mut l = Ledger::new(2000)?;
    l.register(1, 1)?;
    let mut queue = BTreeSet::new();
    let mut samples = vec![];
    let mut completed = vec![];
    for d in 0u32..825 {
        let start = Instant::now();
        if d % 23 == 0 {
            l.rotate(1)?
        }
        if d > 0 && d % 100 == 0 {
            l.adjustment(10000 + d, 1, 10000 + d, 1)?;
            queue.insert((d, d + 10000));
        }
        l.fund(d + 1, d, 10)?;
        l.close(d, Some(d + 1), &[])?;
        queue.insert((d + if d % 47 == 0 { 8 } else { 1 }, d));
        if !(80..90).contains(&d) {
            for _ in 0..slots {
                let Some(&(at, id)) = queue.first() else {
                    break;
                };
                if at > d {
                    break;
                }
                if id >= 10000 {
                    l.correct(1, id, id, &[(1, 1)])?
                } else {
                    l.settle(id, &[(1, 1)])?
                }
                queue.remove(&(at, id));
                completed.push(100000 * d + id);
            }
        }
        let c = l.custody()?;
        assert_eq!(c.actual, 10 * (d as u64 + 1) + (d / 100) as u64);
        assert_eq!(c.funding + c.pending + c.unpaid, c.actual);
        samples.push(start.elapsed().as_nanos());
    }
    let dormant = l.owner_award(0, 1, None).unwrap();
    assert_eq!(dormant.vested(825 * DAY)?, dormant.amount);
    assert_eq!(dormant.paid, 0);
    let eligible = queue.iter().filter(|(at, _)| *at < 825).count();
    assert_eq!(eligible == 0, slots == 2);
    print!("completed{slots}");
    for id in completed {
        print!(" {id}")
    }
    println!();
    print!("ns{slots}");
    for ns in samples {
        print!(" {ns}")
    }
    println!();
    Ok(())
}

fn main() -> Result<()> {
    print!("terms");
    for n in 799..=2001 {
        print!(" {}", duration(n).map(i64::from).unwrap_or(-1))
    }
    println!();
    fee_cases()?;
    opening_limits()?;
    awards()?;
    vesting()?;
    halted()?;
    history(1)?;
    history(2)
}
