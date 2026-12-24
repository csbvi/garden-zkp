use vault_model::encoding::Entry;
use vault_model::field::{fr, Result};
use vault_model::rules::*;

fn shape() -> Shape {
    Shape {
        members: 4,
        nodes: 2,
        ..Shape::profile()
    }
}

fn points(points: [u64; 4], number: u64, day: u64, correction: Option<u64>) -> Decision {
    Decision {
        number,
        day,
        correction,
        points: points.into(),
    }
}

/// Four members with cash, after one close.
fn book() -> (Book, Vec<Entry>) {
    let mut book = Book::new(shape(), [fr(1u64), fr(2u64)], 0);
    let catalog = Catalog::new(&shape()).entries;
    let input = Input {
        enrolled: (0..4).collect(),
        deposits: (0..4).map(|m| (1_000_000, Some(m))).collect(),
        ..Input::default()
    };
    book.close(&catalog, &input).expect("first close");
    (book, catalog)
}

fn settle(book: &mut Book, catalog: &[Entry], funding: u64, d: Vec<Decision>) -> Result<Closed> {
    let input = Input {
        funding,
        decisions: d,
        ..Input::default()
    };
    book.close(catalog, &input)
}

#[test]
fn durations_run_from_125_to_800_days() {
    let days = |fee| duration(&shape(), fee);
    assert_eq!(days(2000), Ok(125));
    assert_eq!(days(1500), Ok(406));
    assert_eq!(days(800), Ok(800));
    assert!((800..2000).all(|f| days(f).unwrap() >= days(f + 1).unwrap()));
    assert!(days(799).is_err() && days(2001).is_err());
}

#[test]
fn corrections_need_a_settled_day_and_no_freeze() {
    let (mut book, catalog) = book();
    settle(&mut book, &catalog, 100, vec![]).unwrap();
    assert_eq!(book.fund_correction(1, 1, 7), Err("day is not settled"));
    assert_eq!(book.fund_correction(1, 2, 7), Err("day is not closed"));
    settle(
        &mut book,
        &catalog,
        0,
        vec![points([1, 0, 0, 0], 0, 1, None)],
    )
    .unwrap();
    assert_eq!(book.fund_correction(0, 1, 7), Err("correction"));
    assert_eq!(book.fund_correction(1, 1, 7), Ok(()));
    // Only the amount that was funded can be settled.
    let mut other = book.clone();
    let wrong = points([0, 1, 0, 0], 1, 1, Some(8));
    assert!(settle(&mut other, &catalog, 0, vec![wrong]).is_err());
    book.freeze(&catalog, 0).unwrap();
    assert_eq!(book.fund_correction(2, 1, 7), Err("frozen"));
    let total = book.total;
    book.late(&points([0, 1, 0, 0], 1, 1, Some(7))).unwrap();
    assert_eq!(book.total, total + 7);
}

#[test]
fn a_day_settles_once_and_in_order() {
    let (mut book, catalog) = book();
    settle(&mut book, &catalog, 100, vec![]).unwrap();
    let state = |b: &Book| format!("{b:?}");
    let before = state(&book);
    let bad = [
        vec![points([1; 4], 0, 1, None), points([1; 4], 1, 1, None)],
        vec![points([1; 4], 1, 0, None), points([1; 4], 0, 1, None)],
        vec![points([1; 4], 0, 3, None)],
        vec![points([1 << 32, 0, 0, 0], 0, 1, None)],
    ];
    for decisions in bad {
        assert!(settle(&mut book, &catalog, 5, decisions).is_err());
        assert_eq!(state(&book), before);
    }
}

#[test]
fn no_points_carries_the_whole_pot() {
    let (mut book, catalog) = book();
    settle(&mut book, &catalog, 100, vec![]).unwrap();
    settle(&mut book, &catalog, 0, vec![points([0; 4], 0, 1, None)]).unwrap();
    assert_eq!(book.carry, 100);
    settle(&mut book, &catalog, 1, vec![]).unwrap();
    assert_eq!((book.carry, book.closed(3).unwrap().pot), (0, 101));
}

#[test]
fn largest_amounts_stay_exact() {
    let mut book = Book::new(shape(), [fr(1u64), fr(2u64)], 0);
    let catalog = Catalog::new(&shape()).entries;
    let input = Input {
        funding: 1,
        enrolled: vec![0, 1],
        deposits: vec![(u64::MAX - 1, Some(0))],
        ..Input::default()
    };
    book.close(&catalog, &input).unwrap();
    assert_eq!(book.total, u64::MAX);
    // One more unit does not fit, and nothing changes.
    assert!(settle(&mut book, &catalog, 1, vec![]).is_err());
    assert_eq!(book.total, u64::MAX);
    let mut book = self::book().0;
    settle(&mut book, &catalog, u64::MAX - 4_000_000, vec![]).unwrap();
    let top = u64::from(u32::MAX);
    let paid = settle(
        &mut book,
        &catalog,
        0,
        vec![points([top, 1, top, 0], 0, 1, None)],
    )
    .unwrap();
    let own = |m: usize| paid.awards[0][m].as_ref().unwrap().amounts[2];
    let pot = u128::from(u64::MAX - 4_000_000);
    let share = pot * u128::from(top) / u128::from(2 * top + 1);
    assert_eq!(u128::from(own(0)), share);
    assert_eq!(own(1), (pot / u128::from(2 * top + 1)) as u64);
    assert_eq!(own(3), 0);
}

#[test]
fn the_unclosed_day_takes_the_carry_once() {
    let (mut book, catalog) = book();
    settle(&mut book, &catalog, 100, vec![]).unwrap();
    settle(&mut book, &catalog, 0, vec![points([0; 4], 0, 1, None)]).unwrap();
    assert!(book.late(&points([1, 0, 0, 0], 1, 3, None)).is_err());
    book.freeze(&catalog, 50).unwrap();
    assert!(settle(&mut book, &catalog, 0, vec![]).is_err());
    assert!(book.late(&points([1, 0, 0, 0], 1, 4, None)).is_err());
    let grants = book.late(&points([1, 0, 0, 0], 1, 3, None)).unwrap();
    assert_eq!(grants[0].as_ref().unwrap().amounts, [0, 0, 150]);
    assert_eq!(book.carry, 0);
    assert!(book.late(&points([1, 0, 0, 0], 2, 3, None)).is_err());
    assert_eq!(book.refund(), Ok(0));
}

#[test]
fn an_account_leaves_once() {
    let (mut book, catalog) = book();
    assert!(book.exit_account(0, 1).is_err());
    book.freeze(&catalog, 0).unwrap();
    assert!(book.exit_account(0, 0).is_err());
    assert!(book.exit_account(0, 1_000_001).is_err());
    assert_eq!(book.exit_account(0, 400_000), Ok(600_000));
    assert!(book.exit_account(0, 1).is_err());
    let rest = [Right::Balance(600_000)];
    assert!(book.exit_notes(&rest, 600_001, 0).is_err());
    assert_eq!(
        book.exit_notes(&rest, 600_000, 0),
        Ok(vec![Right::Balance(0)])
    );
}

#[test]
fn the_catalog_moves_one_phase_at_a_time() {
    let shape = shape();
    let active = [true, true, true, false];
    let next = |c: &Catalog, e: &[Entry]| c.next(&shape, e, &active);
    let start = Catalog::new(&shape);
    let round = Entry::round(&shape, 0, 1, 1, 2, 1500, 2000);
    let phase = |e: Entry, phase| Entry { phase, ..e };
    let refused = [
        phase(round, 2),
        phase(round, 3),
        Entry { round: 0, ..round },
        Entry { owner: 0, ..round },
        Entry { owner: 4, ..round },
        Entry { seeder: 0, ..round },
        Entry {
            duration: 405,
            ..round
        },
        Entry { fee: 799, ..round },
        Entry {
            release: 1,
            ..round
        },
        Entry { node: 2, ..round },
    ];
    for entry in refused {
        assert!(next(&start, &[entry]).is_err(), "{entry:?}");
    }
    let second = Entry::round(&shape, 1, 1, 1, 2, 1500, 2000);
    assert!(next(&start, &[round, second]).is_err());

    let open = next(&start, &[round]).unwrap();
    assert!(next(&open, &[phase(round, 3)]).is_err());
    assert!(next(&open, &[Entry { fee: 1501, ..round }]).is_err());
    assert!(next(&open, &[Entry::vacant(&shape, 0, 0, 1)]).is_err());
    let mut closing = next(&open, &[phase(round, 2)]).unwrap();
    for _ in 1..shape.closing {
        assert!(next(&closing, &[phase(round, 3)]).is_err());
        closing = next(&closing, &[]).unwrap();
    }
    let ended = next(&closing, &[phase(round, 3)]).unwrap();
    assert!(next(&ended, &[phase(round, 3)]).is_err());
    let handed = Entry::round(&shape, 0, 3, 2, 2, 800, 2000);
    assert!(next(&ended, &[handed]).is_err());
    let vacant = next(&ended, &[]).unwrap();
    assert_eq!(vacant.entries[0], Entry::vacant(&shape, 0, 0, 1));
    assert_eq!(next(&vacant, &[handed]).unwrap().entries[0], handed);
    assert!(next(&vacant, &[Entry { round: 1, ..handed }]).is_err());
}
