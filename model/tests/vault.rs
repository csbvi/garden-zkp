use vault_model::encoding::*;
use vault_model::field::{big, fr};
use vault_model::record;
use vault_model::rules::*;
use vault_model::story::{Ask, World, FIRST_DAY};
use vault_model::vault::*;

const DAY: u64 = 86_400;

/// Three members, a funded day and its decision.
fn world() -> (World, Sealed) {
    let mut w = World::new(&Settings::compact(), 3);
    for m in w.members.clone() {
        w.vault.keys_changed(m.leaf()).expect("keys");
    }
    let deposits = (0..3).map(|m| w.deposit(m, 5_000_000)).collect();
    let today = Today {
        deposits,
        funding: 900,
        ..Today::default()
    };
    w.close("first", today);
    let today = Today {
        funding: 8_000_000,
        ..Today::default()
    };
    w.close("second", today);
    let decision = w.post(FIRST_DAY + 1, None, &[(0, 1), (1, 3)]);
    let today = Today {
        decisions: vec![decision],
        ..Today::default()
    };
    let sealed = w.close("third", today);
    (w, sealed)
}

/// A member needs only the seed, the bulletins and the public chain.
#[test]
fn a_member_rebuilds_everything_from_bulletins() {
    let mut w = World::new(&Settings::compact(), 1);
    let member = w.members[0].clone();
    w.vault.keys_changed(member.leaf()).unwrap();
    let deposits = vec![w.deposit(0, 5_000_000)];
    let today = Today {
        deposits,
        ..Today::default()
    };
    let first = w.close("first", today).bulletin;
    let shared = first.points[0].unwrap().times(&member.view);
    let key = record_key(shared).hash();
    let places = w.vault.shape.places() as u64;

    let sealed = w.close("second", Today::default());
    for (sequence, b) in [(1, &first), (2, &sealed.bulletin)] {
        let cipher = b.records[0].as_ref().unwrap();
        let words = decrypt(cipher, 15, [key, b.attempt], record_nonce(sequence, 1)).unwrap();
        assert_eq!(words[0], fr(5_000_000u64));
        let salt = salt(key, b.attempt, places).hash();
        let leaf = account(0, member.b(), key, 5_000_000, &[0; 3], salt).hash();
        assert_eq!(b.accounts[0], leaf);
        let next = ledger(root(&b.accounts, 3), b.rest).hash();
        if sequence == 2 {
            assert_eq!(sealed.public.next_ledger, next);
        }
        assert!(b.records[1..].iter().all(Option::is_none));
    }
    // The fee note of the second close, for a member active before it.
    let grant = Grant {
        b: member.b(),
        day: FIRST_DAY + 1,
        settlement: 0,
        paid: 0,
        salt: salt(key, sealed.bulletin.attempt, 0).hash(),
        durations: vec![800; 4],
        amounts: vec![0; 4],
    };
    assert_eq!(sealed.bulletin.notes[0], grant.record(w.vault.ctx).hash());
}

#[test]
fn a_key_change_moves_the_record_key_and_ends_the_old_one() {
    let (mut w, _) = world();
    let old = w.members[1].clone();
    w.members[1] = old.rotated(&mut w.draw);
    let before = w.vault.seals[1].unwrap();
    let skipped = w.members[1].rotated(&mut w.draw);
    assert!(w.vault.keys_changed(skipped.leaf()).is_err());
    w.vault.keys_changed(w.members[1].leaf()).unwrap();
    // One change may wait at a time.
    assert!(w.vault.keys_changed(skipped.leaf()).is_err());
    let ask = Ask {
        who: 1,
        action: WITHDRAW,
        amount: 1,
        recipient: fr(99u64),
        ..Ask::default()
    };
    let good = w.place(ask);
    let new = std::mem::replace(&mut w.members[1], old);
    let stale = w.place(ask);
    w.members[1] = new;
    let today = Today {
        slots: vec![good, stale],
        ..Today::default()
    };
    let sealed = w.close("rotation", today);
    let reason = |i: usize| sealed.result.outcomes[i].as_ref().unwrap().reason;
    assert_eq!([reason(0), reason(1)], [0, 1]);
    let after = w.vault.seals[1].unwrap();
    assert!(after.b == before.b && after.key != before.key);
}

#[test]
fn corrections_are_funded_during_admission() {
    let (w, _) = world();
    let start = (FIRST_DAY + 3) * DAY;
    let fund = |time: u64| {
        let mut w = w.clone();
        let posted = w.post(FIRST_DAY + 1, Some(5), &[(0, 1)]);
        w.vault.fund_correction(&posted, time)
    };
    assert_eq!(fund(start), Ok(()));
    assert_eq!(fund(start + 71_999), Ok(()));
    assert_eq!(fund(start + 72_000), Err("admission is closed"));
    assert_eq!(fund(start - 1), Err("admission is closed"));
    assert_eq!(fund(start + DAY), Err("admission is closed"));
}

#[test]
fn a_note_pays_only_once_and_only_its_owner() {
    let (mut w, _) = world();
    let depth = w.vault.batch_depth();
    let position = (2 << depth) + 4;
    let (one, two) = (w.members[1].clone(), w.members[2].clone());
    let to = fr(77u64);
    let clock = (FIRST_DAY + 402) * DAY;
    // Three quarters of the pot over 800 days, after 400 of them.
    let mut exit = |m: &Member, positions: &[u64], amount| {
        w.vault
            .exit_notes(m, positions, amount, clock, to)
            .map(|l| l.remainder)
    };
    assert!(exit(&two, &[position], 1).is_err());
    assert!(exit(&one, &[position, position], 1).is_err());
    assert!(exit(&one, &[position], 3_000_001).is_err());
    let left = exit(&one, &[position], 3_000_000).unwrap();
    assert!(matches!(&left[0], Some(Note::Grant(g)) if g.paid == 3_000_000));
    assert_eq!(exit(&one, &[position], 1), Err("spent"));
}

#[test]
fn salts_and_markers_never_repeat() {
    let (w, sealed) = world();
    let mut seen = std::collections::BTreeSet::new();
    for batch in &w.vault.batches {
        assert!(batch.commitments.iter().all(|c| seen.insert(*c)));
    }
    let markers: std::collections::BTreeSet<_> = sealed.public.markers.iter().collect();
    assert_eq!(markers.len(), w.vault.shape.slots);
    assert!(big(w.vault.address).bits() <= 251);
}

/// An order can name a place that a member's own exit fills before the lock.
/// The operators saw neither, and still close the day.
#[test]
fn a_claim_on_what_a_later_exit_left_cannot_stop_a_day() {
    let (mut w, _) = world();
    let member = w.members[1].clone();
    let earned = w.vault.position(2, 4);
    let next = w.vault.position(w.vault.batches.len(), 0);
    let mut placed = w.place(Ask {
        who: 1,
        action: CLAIM,
        amount: 1,
        note: Some(earned),
        ..Ask::default()
    });
    let claim = placed.as_mut().unwrap();
    claim.opening.position = next;

    let clock = (FIRST_DAY + 402) * DAY;
    let mut alone = w.vault.clone();
    let left = alone.exit_notes(&member, &[earned], 1_000, clock, fr(77u64));
    let commitments = left.unwrap().public.commitments;
    w.vault.exit_unseen(1_000, &commitments).unwrap();
    assert_eq!(w.vault.note_root(), alone.note_root());

    let today = Today {
        slots: vec![placed],
        ..Today::default()
    };
    let sealed = w.close("claim", today);
    assert_eq!(sealed.result.outcomes[0].as_ref().unwrap().reason, 8);
}

/// Enrolments go before key changes that arrived earlier, up to `refresh`.
#[test]
fn enrolments_go_before_waiting_key_changes() {
    let settings = Settings::compact().with("capacity.refresh", 2);
    let mut w = World::new(&settings, 4);
    let join = |w: &mut World, m: usize| w.vault.keys_changed(w.members[m].leaf());
    join(&mut w, 0).unwrap();
    join(&mut w, 1).unwrap();
    w.close("first", Today::default());
    w.members[1] = w.members[1].rotated(&mut w.draw);
    w.members[0] = w.members[0].rotated(&mut w.draw);
    for m in [1, 2, 0, 3] {
        join(&mut w, m).unwrap();
    }
    let served = |sealed: Sealed| {
        sealed
            .public
            .refresh
            .iter()
            .map(|r| r.index)
            .collect::<Vec<_>>()
    };
    assert_eq!(served(w.close("second", Today::default())), [3, 4]);
    assert_eq!(served(w.close("third", Today::default())), [2, 1]);
}

#[test]
fn members_read_back_what_a_close_writes() {
    let mut w = World::new(&Settings::compact(), 2);
    for m in w.members.clone() {
        w.vault.keys_changed(m.leaf()).unwrap();
    }
    let deposits = (0..2).map(|m| w.deposit(m, 5_000_000)).collect();
    let today = Today {
        deposits,
        ..Today::default()
    };
    w.close("deposits", today);
    let ask = Ask {
        who: 1,
        action: WITHDRAW,
        amount: 2_000_000,
        recipient: fr(77u64),
        ..Ask::default()
    };
    let slots = vec![None, w.place(ask)];
    let today = Today {
        slots,
        ..Today::default()
    };
    let b = w.close("withdrawal", today).bulletin;
    let key = [w.vault.holding(1).unwrap().seal.key, b.attempt];
    let cipher = b.records[1].as_ref().unwrap();
    let seen = record::open(&w.vault.shape, cipher, key, 2, 1).unwrap();
    assert_eq!((seen.cash, seen.lp), (3_000_000, vec![0; 3]));
    assert_eq!(seen.orders[0], None);
    let done = seen.orders[1].as_ref().unwrap();
    assert_eq!(
        (done.reason, done.amount, done.other),
        (0, 2_000_000, fr(77u64))
    );
    assert!(record::open(&w.vault.shape, cipher, key, 2, 2).is_err());
}

/// The operators promise a slot only for what a close can open, and only to a
/// member it can belong to.
#[test]
fn intake_admits_only_what_a_close_can_carry() {
    let (mut w, _) = world();
    let count = w.vault.batches.len() - 1;
    let claim = Ask {
        who: 1,
        action: CLAIM,
        amount: 1,
        note: Some(w.vault.position(count, 3 + 1)),
        ..Ask::default()
    };
    let good = w.place(claim).unwrap();
    assert!(good.opening.grant.is_some());
    assert_eq!(w.vault.admits(&good), Ok(()));

    let refused = |w: &World, change: &dyn Fn(&mut Placed)| {
        let mut placed = good.clone();
        change(&mut placed);
        w.vault.admits(&placed).unwrap_err()
    };
    let lists: [&dyn Fn(&mut Grant); 4] = [
        &|g| g.durations.truncate(3),
        &|g| g.amounts.push(0),
        &|g| (g.durations, g.amounts) = (vec![], vec![]),
        // As many words as a close expects, in the wrong lists.
        &|g| g.amounts.extend(g.durations.pop()),
    ];
    for change in lists {
        let why = refused(&w, &|p| change(p.opening.grant.as_mut().unwrap()));
        assert!(why.contains("nodes"));
    }
    assert!(refused(&w, &|p| p.order.day += fr(1u64)).contains("day"));
    let strangers: [&dyn Fn(&mut Placed); 4] = [
        &|p| p.opening.sender = None,
        &|p| p.order.amount += fr(1u64),
        &|p| p.order.index = fr(2u64),
        &|p| p.order.index = -fr(1u64),
    ];
    for change in strangers {
        assert!(refused(&w, change).contains("signed"));
    }
    // An old key, and a member whose first close is still to come.
    let new = w.members[1].rotated(&mut w.draw);
    w.vault.keys_changed(new.leaf()).unwrap();
    assert!(refused(&w, &|_| {}).contains("signed"));
    let late = Member::new(3, &mut w.draw);
    w.vault.keys_changed(late.leaf()).unwrap();
    w.members.push(late);
    let early = w.place(Ask { who: 3, ..claim }).unwrap();
    assert!(w.vault.admits(&early).is_err());
}
