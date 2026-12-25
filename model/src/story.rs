//! Synthetic histories: one from an empty vault to the last exit, and one close
//! for every group of rejection reasons.
use crate::encoding::*;
use crate::field::{fr, small, Fr};
use crate::jubjub::{self, public, Point, Signature};
use crate::leaving::{small_part, Left, Public};
use crate::rules::*;
use crate::vault::*;
use ark_ff::AdditiveGroup;
use num_bigint::BigUint;
use serde_json::{json, Value};

pub const FIRST_DAY: u64 = 20_000;
const DAY: u64 = 86_400;

/// One step of a history.
#[derive(Clone, Debug)]
pub struct Step {
    pub name: String,
    pub report: Value,
    /// Name and input of the circuit that proves it.
    pub witness: Option<(&'static str, Value)>,
}

/// A vault with its members, and the catalog role's schedule.
#[derive(Clone, Debug)]
pub struct World {
    pub vault: Vault,
    pub members: Vec<Member>,
    pub draw: Draw,
    /// Yesterday's catalog and today's.
    pub catalog: [Catalog; 2],
    pub steps: Vec<Step>,
    number: u64,
    decision: u64,
}

/// What a member asks for. The rest of the order follows from the day.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ask {
    pub who: usize,
    pub action: u64,
    pub node: usize,
    pub amount: u64,
    pub minimum: u64,
    pub recipient: Fr,
    /// Position of the claimed note.
    pub note: Option<u64>,
}

fn ask(who: usize, action: u64, amount: u64) -> Ask {
    Ask {
        who,
        action,
        amount,
        ..Ask::default()
    }
}

fn strings<T: ToString>(xs: impl IntoIterator<Item = T>) -> Value {
    xs.into_iter().map(|x| Value::from(x.to_string())).collect()
}

impl World {
    pub fn new(settings: &Settings, members: usize) -> Self {
        let (mut draw, mut own) = (Draw::new("story"), Draw::new("vault"));
        // Public addresses are below 2²⁵¹.
        let [address, asset] = [(); 2].map(|_| fr(small_part(own.field())));
        let chain = crate::field::ascii("SN_SEPOLIA");
        let public = Public::new(settings.clone(), chain, address, asset);
        let catalog = Catalog::new(&public.shape);
        Self {
            vault: Vault::new(public, FIRST_DAY, own),
            members: (0..members).map(|i| Member::new(i, &mut draw)).collect(),
            draw,
            catalog: [catalog.clone(), catalog],
            steps: vec![],
            number: 0,
            decision: 0,
        }
    }
    fn shape(&self) -> Shape {
        self.vault.shape
    }
    /// Seconds at an hour of the oldest open day.
    fn clock(&self, hour: u64) -> u64 {
        self.vault.book.day() * DAY + hour * 3600
    }
    fn address(&mut self) -> Fr {
        small_part(self.draw.field()).into()
    }
    fn step(&mut self, name: &str, mut report: Value, witness: Option<(&'static str, Value)>) {
        report["name"] = name.into();
        report["after"] = self.state();
        self.steps.push(Step {
            name: name.into(),
            report,
            witness,
        });
    }

    /// Roots, totals and balances after a step.
    fn state(&self) -> Value {
        let (v, b) = (&self.vault, &self.vault.book);
        b.check().expect("the total covers every balance");
        let mut accounts = vec![];
        for (i, a) in b.accounts.iter().enumerate() {
            if let Some(a) = a {
                accounts
                    .push(json!({"index": i, "cash": a.cash.to_string(), "lp": strings(&a.lp)}));
            }
        }
        json!({
            "sequence": v.sequence,
            "ledger root": v.ledger().to_string(),
            "key root": v.key_root().to_string(),
            "note root": v.note_root().to_string(),
            "total": b.total.to_string(),
            "paid out": b.paid_out.to_string(),
            "private": {
                "carry": b.carry.to_string(), "residue": b.residue.to_string(),
                "unpaid grants": b.grants.to_string(),
                "balance notes": b.balances.to_string(),
                "undecided pots": b.undecided().to_string(), "accounts": accounts,
            },
        })
    }

    fn join(&mut self, name: &str, index: usize, old: Option<&Member>) {
        let member = &self.members[index];
        let witness = self.vault.keys_witness(index, member, old);
        let statement = self.vault.keys_changed(member.leaf()).expect("keys");
        let key = member.leaf().record();
        let report = json!({"statement": statement.json(), "key record": key.json()});
        self.step(name, report, Some(("keys", witness)));
    }

    pub fn deposit(&mut self, member: usize, amount: u64) -> Deposit {
        let salt = self.draw.field();
        Deposit {
            amount,
            target: credit(self.members[member].b(), salt).hash(),
            opening: Some((member, salt)),
        }
    }

    pub fn post(&mut self, day: u64, correction: Option<u64>, points: &[(usize, u64)]) -> Posted {
        let mut all = vec![0; self.shape().members];
        points.iter().for_each(|(m, p)| all[*m] = *p);
        let decision = Decision {
            number: self.decision,
            day,
            correction,
            points: all,
        };
        self.decision += 1;
        Posted {
            decision,
            basis: self.draw.field(),
            salt: self.draw.field(),
        }
    }

    /// Publishes entries for the oldest open day.
    pub fn publish(&mut self, entries: &[Entry]) {
        let accounts = &self.vault.book.accounts;
        let active: Vec<_> = accounts.iter().map(Option::is_some).collect();
        let next = self.catalog[0].next(&self.shape(), entries, &active);
        self.catalog[1] = next.expect("catalog");
    }

    /// Changes an order before its members sign it.
    pub fn place_with(&mut self, ask: Ask, change: impl Fn(&mut Order)) -> Placed {
        self.number += 1;
        let (ctx, member) = (self.vault.ctx, &self.members[ask.who]);
        let request = Request {
            day: self.vault.book.day(),
            number: self.number,
            action: ask.action,
            node: ask.node,
            amount: ask.amount,
            minimum: ask.minimum,
            recipient: ask.recipient,
        };
        let entry = self.catalog[1].entries.get(ask.node);
        let note = ask.note.and_then(|p| Some((p, self.vault.note(p)?)));
        let random = self.draw.field();
        let mut placed = Placed::new(ctx, member, &request, entry, note, random);
        change(&mut placed.order);
        placed.sign(ctx, member);
        let second = small(placed.order.recipient)
            .filter(|i| matches!(ask.action, SEED | TRANSFER) && *i != ask.who as u64)
            .and_then(|i| self.members.get(i as usize));
        if let Some(second) = second {
            placed.cosign(ctx, second);
        }
        placed
    }
    pub fn place(&mut self, ask: Ask) -> Option<Placed> {
        Some(self.place_with(ask, |_| {}))
    }

    pub fn close(&mut self, name: &str, mut today: Today) -> Sealed {
        today.catalog = self.catalog[1].entries.clone();
        let sealed = self.vault.close(&today).expect(name);
        self.catalog[0] = self.catalog[1].clone();
        self.publish(&[]);
        let lists: Vec<_> = sealed.public.lists().iter().map(Record::json).collect();
        let mut outcomes = vec![];
        for (s, o) in sealed.result.outcomes.iter().enumerate() {
            if let Some(o) = o {
                outcomes.push(json!({
                    "slot": s, "action": o.action, "reason": o.reason,
                    "amount": o.amount.to_string(), "fee": o.fee.to_string(),
                    "shows its true marker": o.marked,
                }));
            }
        }
        let report = json!({
            "statement": sealed.statement.json(), "lists": lists, "outcomes": outcomes,
            "forced exits": strings(&sealed.result.forced), "bulletin": bulletin(&sealed.bulletin),
        });
        self.step(name, report, Some(("close", sealed.witness.clone())));
        sealed
    }

    /// Posts a correction and funds it at an hour of the open day.
    fn correct(&mut self, hour: u64, day: u64, amount: u64, points: &[(usize, u64)]) -> Posted {
        let posted = self.post(day, Some(amount), points);
        let funded = self.vault.fund_correction(&posted, self.clock(hour));
        funded.expect("correction");
        let report = json!({
            "number": posted.decision.number, "day": day, "amount": amount.to_string(),
            "scores": scores(self.vault.ctx, day, posted.basis, posted.salt, &posted.decision.points).json(),
        });
        self.step(&format!("correction funded for day {day}"), report, None);
        posted
    }

    fn left(&mut self, name: &str, left: &Left) {
        let s = left.signature;
        let report = json!({
            "statement": left.statement.json(),
            "message": left.public.message(self.vault.ctx).json(),
            "signature": strings([s.r.0, s.r.1, s.s]),
        });
        self.step(name, report, Some(("exit", left.witness.clone())));
    }

    fn late(&mut self, name: &str, posted: &Posted) {
        let out = self.vault.late(posted).expect(name);
        let report =
            json!({"statement": out.statement.json(), "bulletin": bulletin(&out.bulletin)});
        self.step(name, report, Some(("award", out.witness)));
    }

    fn collect(&mut self, name: &str, member: usize, position: u64) {
        let m = self.members[member].clone();
        let paid = self.vault.collect(&m, position).expect(name);
        let report = json!({"statement": paid.statement.json(), "amount": paid.amount.to_string()});
        self.step(name, report, Some(("collect", paid.witness)));
    }

    fn newest(&self, place: usize) -> u64 {
        self.vault.position(self.vault.batches.len() - 1, place)
    }
    /// A member's note for the first decision of the newest batch.
    fn granted(&self, member: usize) -> u64 {
        self.newest(member * (1 + self.shape().decisions) + 1)
    }
    /// The claim remainder of a slot of the newest batch. Its ticket follows.
    fn slot_note(&self, slot: usize) -> u64 {
        self.newest(self.shape().members * (1 + self.shape().decisions) + 2 * slot)
    }
}

fn bulletin(b: &Bulletin) -> Value {
    json!({"attempt": b.attempt.to_string(), "rest": b.rest.to_string(), "root": b.root.to_string()})
}

/// Members: 0 owns node 0, 1 seeds it, 2 only contributes, 3 enters.
pub fn story(settings: &Settings) -> World {
    let mut w = World::new(settings, 4);
    let shape = w.shape();
    w.step("empty vault", json!({}), None);

    // Day 0: members join. One deposit opens to nobody and is returned.
    for i in 0..4 {
        w.join(&format!("enrol member {i}"), i, None);
    }
    let mut deposits: Vec<_> = (0..3).map(|i| w.deposit(i, 500_000_000)).collect();
    deposits.push(Deposit {
        amount: 100_000,
        target: w.draw.field(),
        opening: None,
    });
    let today = Today {
        deposits,
        ..Today::default()
    };
    w.close("enrolment and deposits", today);

    // Day 1: a funded day without orders.
    let today = Today {
        funding: 10_000_000,
        deposits: vec![w.deposit(3, 200_000_000)],
        ..Today::default()
    };
    w.close("funding", today);

    // Day 2: the round opens. An entry on the day of the seed is refused.
    w.publish(&[Entry::round(&shape, 0, 1, 1, 2, 1500, 2000)]);
    let seed = w.place(Ask {
        minimum: 300_000_000,
        ..ask(1, SEED, 300_000_000)
    });
    let early = w.place(ask(3, ENTER, 1_000_000));
    let today = Today {
        slots: vec![seed, None, early],
        ..Today::default()
    };
    w.close("seed", today);

    // Day 3: entry, and the first decision pays a member without a node.
    let enter = w.place(Ask {
        minimum: 85_000_001,
        ..ask(3, ENTER, 100_000_001)
    });
    let today = Today {
        slots: vec![enter],
        funding: 20_000_000,
        decisions: vec![w.post(FIRST_DAY + 1, None, &[(2, 7), (0, 3)])],
        ..Today::default()
    };
    w.close("entry", today);
    let reward = w.granted(2);

    // Day 4: a transfer, with the recipient's signature.
    let transfer = w.place(Ask {
        recipient: fr(2u64),
        ..ask(1, TRANSFER, 50_000_000)
    });
    let today = Today {
        slots: vec![None, transfer],
        funding: 5_000_003,
        ..Today::default()
    };
    w.close("transfer", today);

    // Day 5: two redemptions. The second is above what is left.
    let slots = [40_000_000, 50_000_000].map(|a| w.place(ask(3, REDEEM, a)));
    let today = Today {
        slots: slots.into(),
        ..Today::default()
    };
    w.close("redemption", today);

    // Day 6: a withdrawal, and the late scores of days 4 and 2. Nobody earned
    // on day 2, so its pot is carried.
    let withdraw = Ask {
        recipient: w.address(),
        ..ask(3, WITHDRAW, 120_000_000)
    };
    let today = Today {
        slots: vec![w.place(withdraw)],
        decisions: vec![
            w.post(FIRST_DAY + 4, None, &[(0, 11), (2, 2), (3, 1)]),
            w.post(FIRST_DAY + 2, None, &[]),
        ],
        ..Today::default()
    };
    w.close("ticket and late scores", today);
    let (ticket, backer) = (w.slot_note(0) + 1, w.granted(1));
    w.collect("ticket collected", 3, ticket);

    // Day 7: missed. The key change in the queue is still processed.
    let old = w.members[3].clone();
    w.members[3] = old.rotated(&mut w.draw);
    w.join("key change", 3, Some(&old));
    let today = Today {
        deposits: vec![w.deposit(0, 1_000_000)],
        missed: true,
        ..Today::default()
    };
    w.close("missed day", today);

    // Day 8: a direct collection before the lock, a claim, an order with the
    // new key, a forced exit and a correction.
    let (clock, m, to) = (w.clock(9), w.members[1].clone(), w.address());
    let left = w.vault.exit_notes(&m, &[backer], 1_000, clock, to);
    w.left("reward collected directly", &left.expect("collection"));
    let correction = w.correct(10, FIRST_DAY + 1, 777_777, &[(0, 1), (2, 1)]);
    let to = w.address();
    let request = w.vault.exit_request(&m, clock, to);
    w.left("forced exit request", &request.expect("request"));
    let claim = w.place(Ask {
        note: Some(reward),
        ..ask(2, CLAIM, 40_000)
    });
    let again = w.place(ask(3, ENTER, 10_000_000));
    let today = Today {
        slots: vec![claim, again],
        forced: vec![(1, to)],
        decisions: vec![correction],
        funding: 3_000_000,
        ..Today::default()
    };
    w.close("forced exit, claim and correction", today);
    let (claimed, corrected) = (w.slot_note(0), w.granted(0));
    let forced = w.slot_note(shape.slots);

    // Day 9 is funded, also for a correction of day 4, and never closes.
    let correction = w.correct(10, FIRST_DAY + 4, 1_000, &[(2, 1), (3, 2)]);
    let catalog = w.catalog[1].entries.clone();
    w.vault.freeze(&catalog, 6_000_000).expect("freeze");
    w.step("freeze", json!({}), None);
    let late = w.post(FIRST_DAY + 9, None, &[(0, 5), (2, 5)]);
    w.late("late award for the unclosed day", &late);
    let own = w.granted(0);
    let late = w.post(FIRST_DAY + 8, None, &[(3, 1)]);
    w.late("late award", &late);
    w.late("late correction", &correction);
    w.collect("forced exit collected", 1, forced);

    let clock = w.clock(0) + 5 * DAY;
    let mut balance = 0;
    for member in [0, 2, 3] {
        let account = w.vault.book.accounts[member].clone().expect("active");
        let all = account.cash + account.lp.iter().sum::<u64>();
        // Member 0 leaves five units behind.
        let amount = if member == 0 { all - 5 } else { all };
        let (m, to) = (w.members[member].clone(), w.address());
        let left = w.vault.exit_account(&m, amount, clock, to);
        let name = format!("account exit of member {member}");
        w.left(&name, &left.expect("exit"));
        if member == 0 {
            balance = w.newest(0);
        }
    }
    let clock = clock + 900 * DAY;
    let rights = [balance, corrected, own];
    let due = |p: &u64| match w.vault.note(*p) {
        Some(Note::Grant(g)) => g.available(clock / DAY),
        Some(Note::Balance { amount, .. }) => *amount,
        _ => 0,
    };
    let all = rights.iter().map(due).sum();
    let (m, to) = (w.members[0].clone(), w.address());
    let left = w.vault.exit_notes(&m, &rights, all, clock, to);
    w.left("balance and grants, paid in full", &left.expect("exit"));
    let (m, to) = (w.members[2].clone(), w.address());
    let left = w.vault.exit_notes(&m, &[claimed], 1_000_000, clock, to);
    w.left("part of a grant", &left.expect("exit"));
    w
}

type Change = Box<dyn Fn(&mut Order)>;

/// One order of a rejection close.
struct Case {
    name: &'static str,
    reason: u64,
    /// A later check the same order also fails.
    also: u64,
    ask: Ask,
    change: Change,
}

fn case(name: &'static str, reason: u64, ask: Ask) -> Case {
    Case {
        name,
        reason,
        also: 0,
        ask,
        change: Box::new(|_| {}),
    }
}

impl Case {
    fn also(mut self, reason: u64) -> Self {
        self.also = reason;
        self
    }
    fn set(mut self, field: fn(&mut Order) -> &mut Fr, value: Fr) -> Self {
        let first = self.change;
        self.change = Box::new(move |o| {
            first(o);
            *field(o) = value;
        });
        self
    }
}

/// Three closes and a direct exit. Then the notes of members 1 to 3 from the
/// first decision, and what the exit of member 1 left.
fn eventful(settings: &Settings) -> (World, [u64; 4]) {
    // Member 4 joins too late to be active. Member 5 never joins.
    let mut w = World::new(settings, 6);
    let shape = w.shape();
    (0..4).for_each(|i| w.join("enrol", i, None));
    let today = Today {
        deposits: (0..4).map(|i| w.deposit(i, 500_000_000)).collect(),
        funding: 40_000_000,
        ..Today::default()
    };
    w.close("first", today);
    let today = Today {
        funding: 80_000_000,
        ..Today::default()
    };
    w.close("second", today);
    // Member 0 owns node 0, seeded by member 1. Member 2 owns node 1, not
    // seeded yet, and member 3 may seed it.
    w.publish(&[
        Entry::round(&shape, 0, 1, 1, 2, 1500, 2000),
        Entry::round(&shape, 1, 3, 4, 4, 800, 3500),
    ]);
    let today = Today {
        slots: vec![w.place(ask(1, SEED, 100_000_000))],
        decisions: vec![w.post(FIRST_DAY + 1, None, &[(1, 1), (2, 1), (3, 2)])],
        ..Today::default()
    };
    w.close("third", today);
    let [first, second, third] = [1, 2, 3].map(|m| w.granted(m));
    // Member 1 collects directly, which spends the marker of its note.
    let (clock, m, to) = (w.clock(9), w.members[1].clone(), w.address());
    let left = w.vault.exit_notes(&m, &[first], 1_000, clock, to);
    w.left("collection", &left.expect("collection"));
    let remainder = w.newest(0);
    w.join("enrol", 4, None);
    (w, [first, second, third, remainder])
}

/// Closes on the same state, each with four orders. Later orders in a close may
/// depend on earlier ones.
pub fn rejections(settings: &Settings) -> Vec<Step> {
    let (mut w, [first, second, third, remainder]) = eventful(settings);
    let (one, max) = (fr(1u64), -fr(1u64));
    let (huge, asset) = (fr(u64::MAX) + one, w.vault.asset);
    let yesterday = fr(FIRST_DAY + 2);
    let claim = |who, amount, note| Ask {
        note: Some(note),
        ..ask(who, CLAIM, amount)
    };
    let to_member = |ask: Ask, member: u64| Ask {
        recipient: fr(member),
        ..ask
    };
    let to = |ask: Ask, recipient| Ask { recipient, ..ask };
    let node = |ask: Ask, node| Ask { node, ..ask };
    let amount = |ask: Ask, amount| Ask { amount, ..ask };
    let least = |ask: Ask, minimum| Ask { minimum, ..ask };
    let enter = ask(3, ENTER, 1_000_000);
    let seed = to_member(node(ask(3, SEED, 1_000_000), 1), 2);
    let redeem = ask(1, REDEEM, 5_000);
    let transfer = to_member(ask(1, TRANSFER, 5_000), 2);
    let withdraw = to(ask(3, WITHDRAW, 5_000), w.address());

    let groups = vec![
        (
            "accepted 1",
            vec![
                case("seed", 0, seed),
                case("entry", 0, enter),
                case("transfer", 0, transfer),
                case("claim", 0, claim(2, 1_000, second)),
            ],
        ),
        (
            "accepted 2",
            vec![
                case("redemption", 0, redeem),
                case("withdrawal", 0, withdraw),
                case("claim of what an exit left", 0, claim(1, 1_000, remainder)),
                case("transfer to oneself", 0, to_member(transfer, 1)),
            ],
        ),
        (
            "reason 1, sender",
            vec![
                case("unknown action", 1, enter).set(|o| &mut o.action, fr(8u64)),
                case("position outside the tree", 1, enter).set(|o| &mut o.index, max),
                case("position without keys", 1, ask(5, ENTER, 1_000_000)),
                case("another epoch", 1, enter).set(|o| &mut o.epoch, fr(2u64)),
            ],
        ),
        (
            "reason 1, signature",
            vec![
                case("keys not processed yet", 1, ask(4, ENTER, 1_000_000)),
                case("signed by another member", 1, enter).set(|o| &mut o.index, one),
                case("signature and day", 1, enter)
                    .set(|o| &mut o.index, one)
                    .set(|o| &mut o.day, yesterday)
                    .also(2),
                case("another day", 2, enter).set(|o| &mut o.day, yesterday),
            ],
        ),
        (
            "reason 2, number",
            vec![
                case("number above 64 bits", 2, enter).set(|o| &mut o.number, huge),
                case("number 0", 2, enter).set(|o| &mut o.number, Fr::ZERO),
                case("accepted number", 0, enter).set(|o| &mut o.number, fr(1000u64)),
                case("same number, and amount 0", 2, amount(enter, 0))
                    .set(|o| &mut o.number, fr(1000u64))
                    .also(3),
            ],
        ),
        (
            "reason 3, amount",
            vec![
                case("amount 0", 3, amount(redeem, 0)),
                case("amount above 64 bits", 3, redeem).set(|o| &mut o.amount, huge),
                case("below min_order", 3, amount(transfer, 999)),
                case("entry LP below minimum", 3, least(enter, 850_001)),
            ],
        ),
        (
            "reason 3, minimum",
            vec![
                case("minimum on a redemption", 3, least(redeem, 1)),
                case("minimum above 64 bits", 3, enter).set(|o| &mut o.minimum, max),
                case("entry to no node", 3, enter)
                    .set(|o| &mut o.node, max)
                    .also(4),
                case("minimum and round", 3, least(redeem, 1))
                    .set(|o| &mut o.round, Fr::ZERO)
                    .also(4),
            ],
        ),
        (
            "reason 4",
            vec![
                case("another round", 4, enter).set(|o| &mut o.round, fr(2u64)),
                case("another catalog entry", 4, enter).set(|o| &mut o.terms, one),
                case("node on a withdrawal", 4, withdraw).set(|o| &mut o.node, one),
                case("redemption from no node", 4, redeem)
                    .set(|o| &mut o.node, max)
                    .also(7),
            ],
        ),
        (
            "reason 5",
            vec![
                case("entry without backing", 5, node(enter, 1)),
                case("not the seeder", 5, Ask { who: 1, ..seed }),
                case(
                    "node with backers",
                    5,
                    to_member(ask(1, SEED, 1_000_000), 0),
                ),
                case("terms and backing", 4, node(enter, 1))
                    .set(|o| &mut o.terms, one)
                    .also(5),
            ],
        ),
        (
            "reasons 5 and 6, seed",
            vec![
                case("not the owner", 6, to_member(seed, 1)),
                case("first seed", 0, seed),
                case("second seed", 5, seed),
                case("backing and recipient", 5, to_member(node(enter, 1), 1)).also(6),
            ],
        ),
        (
            "reason 6",
            vec![
                case("recipient on an entry", 6, to_member(enter, 1)),
                case("transfer to no active member", 6, to_member(transfer, 5)),
                case("recipient did not sign", 6, transfer),
                case(
                    "recipient and balance",
                    6,
                    amount(to_member(enter, 1), 600_000_000),
                )
                .also(7),
            ],
        ),
        (
            "reason 7",
            vec![
                case("more cash than held", 7, amount(withdraw, 500_000_001)),
                case("all of the cash", 0, amount(withdraw, 500_000_000)),
                case("cash used by an earlier slot", 7, enter),
                case("balance and note", 7, amount(redeem, 200_000_000))
                    .set(|o| &mut o.note, one)
                    .also(8),
            ],
        ),
        (
            "reason 8, marker",
            vec![
                case("marker already spent", 8, claim(1, 1_000, first)),
                case("first claim", 0, claim(2, 1_000, second)),
                case("second claim of the note", 8, claim(2, 1_000, second)),
                case("more than vested", 8, claim(3, 1_000_000, third)),
            ],
        ),
        (
            "reason 8, note",
            vec![
                case("not the note in the order", 8, claim(2, 1_000, second))
                    .set(|o| &mut o.note, one),
                case("note of another member", 8, claim(3, 1_000, second)),
                case("another position", 8, claim(2, 1_000, second)),
                case("position after the last batch", 8, claim(2, 1_000, second)),
            ],
        ),
        (
            "reason 9",
            vec![
                case("the asset as destination", 9, to(withdraw, asset)),
                case("no destination", 9, to(withdraw, Fr::ZERO)),
                case("destination above 251 bits", 9, to(withdraw, max)),
                case("note and destination", 8, to(withdraw, asset))
                    .set(|o| &mut o.note, one)
                    .also(9),
            ],
        ),
    ];
    groups
        .into_iter()
        .map(|(name, cases)| rejected(&w, name, cases))
        .collect()
}

/// Name, reason, order and what is wrong with its opening.
type Opened = (&'static str, u64, Ask, fn(&mut Opening));

/// Closes with orders that are signed well but opened badly, because nothing
/// checks an opening but the operators and the circuit.
pub fn openings(settings: &Settings) -> Vec<Step> {
    let (w, [_, second, ..]) = eventful(settings);
    let claim = Ask {
        note: Some(second),
        ..ask(2, CLAIM, 1_000)
    };
    let enter = ask(3, ENTER, 1_000_000);
    let transfer = Ask {
        recipient: fr(2u64),
        ..ask(1, TRANSFER, 5_000)
    };
    let changes: Vec<Opened> = vec![
        ("R off the curve", 1, enter, |o| {
            sender(o).r = Point(fr(1u64), fr(1u64))
        }),
        ("R of order 2", 1, enter, |o| {
            sender(o).r = Point(Fr::ZERO, -fr(1u64))
        }),
        ("S raised by the order", 1, enter, |o| {
            sender(o).s += Fr::from(jubjub::order())
        }),
        ("largest S", 1, enter, |o| sender(o).s = -fr(1u64)),
        ("second R off the curve", 6, transfer, |o| {
            o.second.as_mut().expect("signed").r = Point(-fr(1u64), Fr::ZERO)
        }),
        ("second S too large", 6, transfer, |o| {
            o.second.as_mut().expect("signed").s = -fr(1u64)
        }),
        ("claim without a note", 8, claim, |o| o.grant = None),
        ("another secret", 8, claim, |o| o.nk = -fr(1u64)),
        ("position with the right low bits", 8, claim, |o| {
            o.position |= 1 << 63
        }),
        ("largest position", 8, claim, |o| o.position = u64::MAX),
        ("paid more than granted", 8, claim, |o| {
            grant(o).paid = u64::MAX
        }),
        ("a day to come", 8, claim, |o| grant(o).day = u64::MAX),
        ("largest settlement", 8, claim, |o| {
            grant(o).settlement = u64::MAX
        }),
        ("durations of 0", 8, claim, |o| grant(o).durations.fill(0)),
        ("largest durations", 8, claim, |o| {
            grant(o).durations.fill(u64::MAX)
        }),
        ("largest amounts", 8, claim, |o| {
            grant(o).amounts.fill(u64::MAX)
        }),
        ("note on an entry", 0, enter, |o| {
            o.position = u64::MAX;
            o.nk = -fr(1u64);
        }),
    ];
    let close = |four: &[Opened]| {
        let mut w = w.clone();
        w.steps.clear();
        let mut slots = vec![];
        for (_, _, ask, change) in four {
            let mut placed = w.place_with(*ask, |_| {});
            change(&mut placed.opening);
            slots.push(Some(placed));
        }
        let names: Vec<_> = four.iter().map(|c| c.0).collect();
        let today = Today {
            slots,
            ..Today::default()
        };
        let sealed = w.close(&names.join(", "), today);
        for (outcome, (name, reason, ..)) in sealed.result.outcomes.iter().zip(four) {
            assert_eq!(outcome.as_ref().expect("order").reason, *reason, "{name}");
        }
        w.steps.remove(0)
    };
    changes.chunks(4).map(close).collect()
}
fn sender(o: &mut Opening) -> &mut Signature {
    o.sender.as_mut().expect("signed")
}
fn grant(o: &mut Opening) -> &mut Grant {
    o.grant.as_mut().expect("claimed")
}

fn rejected(w: &World, name: &str, cases: Vec<Case>) -> Step {
    let mut w = w.clone();
    w.steps.clear();
    let beyond = w.vault.position(w.vault.batches.len(), 0);
    let placed: Vec<_> = cases
        .iter()
        .map(|c| {
            let mut order = w.place_with(c.ask, &c.change);
            match c.name {
                "recipient did not sign" => order.opening.second = None,
                "another position" => order.opening.position += 1,
                "position after the last batch" => order.opening.position = beyond,
                _ => {}
            }
            order
        })
        .collect();
    let today = Today {
        slots: placed.iter().cloned().map(Some).collect(),
        ..Today::default()
    };
    let sealed = w.close(name, today);
    let mut orders = vec![];
    for (i, (c, p)) in cases.iter().zip(&placed).enumerate() {
        let outcome = sealed.result.outcomes[i].as_ref().expect("order");
        assert_eq!(outcome.reason, c.reason, "{}", c.name);
        let order = p.order.record(w.vault.ctx);
        let leaf = slot(order.hash(), &p.opening, w.shape().nodes);
        let mut out = json!({
            "name": c.name, "reason": c.reason, "order": order.json(), "slot": leaf.json(),
            "marker": sealed.public.markers[i].to_string(),
            "shows its true marker": outcome.marked,
        });
        if c.also != 0 {
            out["also fails"] = c.also.into();
        }
        orders.push(out);
    }
    let mut step = w.steps.remove(0);
    step.report["orders"] = orders.into();
    step
}

/// The three operators promise a leaf for one slot, and another one is locked.
pub fn omission(world: &World) -> Value {
    let mut draw = Draw::new("operators");
    let secrets: [BigUint; 3] = std::array::from_fn(|_| draw.scalar());
    let ctx = world.vault.ctx;
    let (day, index) = (FIRST_DAY + 3, 2);
    let promise = promise(ctx, day, index as u64, draw.field());
    let mut leaves: Vec<_> = (0..world.shape().slots).map(|_| draw.field()).collect();
    leaves[index] = empty_slot(draw.field()).hash();
    let depth = depth(leaves.len());
    let keys: [Point; 3] = std::array::from_fn(|i| public(&secrets[i]));
    let signatures = secrets.iter().map(|s| {
        let s = jubjub::sign(s, promise.hash());
        strings([s.r.0, s.r.1, s.s])
    });
    json!({
        "name": "challenge of an omitted order",
        "statement": challenge(ctx, day, root(&leaves, depth), keys).json(),
        "promise": promise.json(), "signatures": signatures.collect::<Vec<_>>(),
        "inbox": strings(&leaves), "path": strings(path(&leaves, depth, index)),
    })
}
