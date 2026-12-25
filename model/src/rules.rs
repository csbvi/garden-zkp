//! The money rules: one day's close, awards, exits and the catalog. Amounts are
//! exact integers. Callers supply what cryptography decides, such as whether a
//! signature is valid. Every change is checked against the total.
use crate::encoding::{usable, Entry, Grant, Order, Settings};
use crate::field::{fr, small, Fr, Result};
use ark_ff::AdditiveGroup;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SEED: u64 = 1;
pub const ENTER: u64 = 2;
pub const REDEEM: u64 = 3;
pub const TRANSFER: u64 = 4;
pub const CLAIM: u64 = 5;
pub const WITHDRAW: u64 = 6;
/// A forced exit in a member's record.
pub const LEAVE: u64 = 7;

/// Fixed sizes and the settings that change amounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub members: usize,
    pub nodes: usize,
    pub slots: usize,
    pub deposits: usize,
    pub refresh: usize,
    pub forced: usize,
    pub decisions: usize,
    pub exit_notes: usize,
    pub note_depth: usize,
    pub min_order: u64,
    pub no_round: u64,
    pub fees: (u64, u64),
    /// The backers' share of what an owner earns, least and most.
    pub paybacks: (u64, u64),
    pub closing: u64,
}

impl From<&Settings> for Shape {
    fn from(s: &Settings) -> Self {
        let size = |name: &str| s.get(&format!("capacity.{name}")) as usize;
        let policy = |name: &str| s.get(&format!("policy.{name}"));
        Self {
            members: size("members"),
            nodes: size("nodes"),
            slots: size("slots"),
            deposits: size("deposits"),
            refresh: size("refresh"),
            forced: size("forced"),
            decisions: size("decisions"),
            exit_notes: size("exit_notes"),
            note_depth: size("note_depth"),
            min_order: s.get("asset.min_order"),
            no_round: policy("no_round_days"),
            fees: (policy("fee_min_bps"), policy("fee_max_bps")),
            paybacks: (policy("payback_min_bps"), policy("payback_max_bps")),
            closing: policy("closing_days"),
        }
    }
}

impl Shape {
    pub fn profile() -> Self {
        Self::from(&Settings::profile("daily"))
    }
    /// Notes in a batch.
    pub fn places(&self) -> usize {
        self.members * (1 + self.decisions) + 2 * self.slots + self.forced
    }
}

/// Vesting days for a fee in basis points, rounded to the nearest day.
pub fn duration(shape: &Shape, fee: u64) -> Result<u64> {
    if fee < shape.fees.0 || fee > shape.fees.1 {
        return Err("fee");
    }
    Ok(125 + ((2000 - fee) * 675 + 600) / 1200)
}

fn sum(xs: impl IntoIterator<Item = u64>) -> u128 {
    xs.into_iter().map(u128::from).sum()
}

fn to_u64(x: u128) -> Result<u64> {
    u64::try_from(x).map_err(|_| "amount above 64 bits")
}

fn add(to: &mut u64, amount: u64) -> Result<()> {
    *to = to.checked_add(amount).ok_or("amount above 64 bits")?;
    Ok(())
}

/// `floor(a × b / c)`.
fn share(a: u64, b: u64, c: u128) -> u64 {
    // Never above `a`, because `b` is a part of `c`.
    (u128::from(a) * u128::from(b) / c) as u64
}

impl Entry {
    /// A node without a round.
    pub fn vacant(shape: &Shape, node: u64, owner: u64, round: u64) -> Self {
        Self {
            node,
            owner,
            round,
            seeder: 0,
            fee: 0,
            payback: 0,
            duration: shape.no_round,
            release: 0,
            phase: 0,
        }
    }
    pub fn round(
        shape: &Shape,
        node: u64,
        owner: u64,
        round: u64,
        seeder: u64,
        fee: u64,
        payback: u64,
    ) -> Self {
        Self {
            node,
            owner,
            round,
            seeder,
            fee,
            payback,
            duration: duration(shape, fee).unwrap_or(0),
            release: 0,
            phase: 1,
        }
    }
}

/// The public catalog, one list of entries per day.
#[derive(Clone, Debug)]
pub struct Catalog {
    pub entries: Vec<Entry>,
    /// Catalog days each node has spent in phase 2.
    closing: Vec<u64>,
}

impl Catalog {
    pub fn new(shape: &Shape) -> Self {
        let vacant = |n| Entry::vacant(shape, n as u64, 0, 0);
        Self {
            entries: (0..shape.nodes).map(vacant).collect(),
            closing: vec![0; shape.nodes],
        }
    }
    /// The next day's catalog. `active` is by position.
    pub fn next(&self, shape: &Shape, published: &[Entry], active: &[bool]) -> Result<Self> {
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .map(|e| match e.phase {
                3 => Entry::vacant(shape, e.node, 0, e.round),
                _ => *e,
            })
            .collect();
        for e in published {
            let old = self.entries.get(e.node as usize).ok_or("node")?;
            self.check(shape, old, e)?;
            entries[e.node as usize] = *e;
        }
        let mut owners = BTreeSet::new();
        for e in &entries {
            let known = |x: u64| x == 0 || active.get(x as usize - 1) == Some(&true);
            if !known(e.owner) || !known(e.seeder) {
                return Err("member is not active");
            }
            if e.owner != 0 && !owners.insert(e.owner) {
                return Err("one node per owner");
            }
        }
        let closing = entries.iter().zip(&self.closing);
        let closing = closing
            .map(|(e, days)| if e.phase == 2 { days + 1 } else { 0 })
            .collect();
        Ok(Self { entries, closing })
    }
    fn check(&self, shape: &Shape, old: &Entry, new: &Entry) -> Result<()> {
        let opens = new.phase == 1 && old.phase != 1;
        if new.phase == 0 {
            let owner = if old.phase == 0 { new.owner } else { 0 };
            if !matches!(old.phase, 0 | 3) {
                return Err("phase");
            }
            if *new != Entry::vacant(shape, new.node, owner, old.round) {
                return Err("vacant node");
            }
        } else if opens {
            if !matches!(old.phase, 0 | 3) {
                return Err("phase");
            }
            if new.owner == 0 || new.seeder == 0 {
                return Err("a round needs an owner and a seeder");
            }
            if old.phase == 3 && new.owner != old.owner {
                return Err("a node keeps its owner until phase 0");
            }
            if new.round <= old.round {
                return Err("round number");
            }
            if new.payback < shape.paybacks.0 || new.payback > shape.paybacks.1 {
                return Err("payback");
            }
            let same = Entry {
                duration: duration(shape, new.fee)?,
                release: 0,
                ..*new
            };
            if *new != same {
                return Err("terms");
            }
        } else {
            if !matches!((old.phase, new.phase), (1, 1 | 2) | (2, 2 | 3)) {
                return Err("phase");
            }
            if new.phase == 3 && self.closing[new.node as usize] < shape.closing {
                return Err("closing days");
            }
            let same = Entry {
                phase: old.phase,
                ..*new
            };
            if same != *old {
                return Err("terms are fixed");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub cash: u64,
    pub lp: Vec<u64>,
}

impl Account {
    pub fn empty(nodes: usize) -> Self {
        Self {
            cash: 0,
            lp: vec![0; nodes],
        }
    }
    pub fn all(&self) -> u128 {
        u128::from(self.cash) + sum(self.lp.iter().copied())
    }
}

/// The node a member owns in a catalog.
pub fn owned(catalog: &[Entry], member: usize) -> Option<usize> {
    catalog.iter().position(|e| e.owner == member as u64 + 1)
}

impl Grant {
    /// A grant of one day, without beneficiary and salt. `amounts` are the
    /// shares by node and `own` vests over `duration`.
    pub fn new(
        catalog: &[Entry],
        day: u64,
        settlement: u64,
        mut amounts: Vec<u64>,
        own: u64,
        duration: u64,
    ) -> Self {
        amounts.push(own);
        let mut durations: Vec<_> = catalog.iter().map(|e| e.duration).collect();
        durations.push(duration);
        Self {
            b: Fr::ZERO,
            day,
            settlement,
            paid: 0,
            salt: Fr::ZERO,
            durations,
            amounts,
        }
    }
    pub fn granted(&self) -> u128 {
        sum(self.amounts.iter().copied())
    }
    /// `ended` is the number of days that have ended, counted from day 0.
    pub fn vested(&self, ended: u64) -> u128 {
        let days = ended.saturating_sub(self.day + 1);
        let each = self.amounts.iter().zip(&self.durations);
        each.map(|(a, t)| u128::from(*a) * u128::from(days.min(*t)) / u128::from((*t).max(1)))
            .sum()
    }
    pub fn available(&self, ended: u64) -> u64 {
        self.vested(ended).saturating_sub(self.paid.into()) as u64
    }
}

/// What the proof learns about a claimed note.
#[derive(Clone, Debug)]
pub struct Claim {
    pub grant: Grant,
    /// The note matches the order, is the sender's and is at its position.
    pub real: bool,
    pub marker: Fr,
    pub spent: bool,
}

#[derive(Clone, Debug)]
pub struct Slot {
    pub order: Order,
    /// Known in the key root, current epoch and a valid signature.
    pub authorized: bool,
    /// The recipient's signature over the same order is valid.
    pub cosigned: bool,
    pub claim: Option<Claim>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// 0 when accepted.
    pub reason: u64,
    /// 0 when unknown.
    pub action: u64,
    /// 0 when it is not a `u64`.
    pub amount: u64,
    pub fee: u64,
    /// The claim publishes its true marker.
    pub marked: bool,
}

/// Points for one closed day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub number: u64,
    pub day: u64,
    pub correction: Option<u64>,
    pub points: Vec<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct Input {
    pub funding: u64,
    pub slots: Vec<Option<Slot>>,
    /// Positions, in queue order.
    pub forced: Vec<usize>,
    pub decisions: Vec<Decision>,
    pub enrolled: Vec<usize>,
    /// Amount, and the position it opens to.
    pub deposits: Vec<(u64, Option<usize>)>,
}

/// Grants by position, without beneficiary and salt.
pub type Grants = Vec<Option<Grant>>;

#[derive(Clone, Debug, Default)]
pub struct Closed {
    pub outcomes: Vec<Option<Outcome>>,
    /// Ticket amounts.
    pub forced: Vec<u64>,
    pub fees: Grants,
    pub awards: Vec<Grants>,
    pub returned: Vec<bool>,
    pub tickets: u64,
}

/// What a later decision needs from a closed day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Day {
    pub accounts: Vec<Option<Account>>,
    pub catalog: Vec<Entry>,
    pub pot: u64,
    pub settled: bool,
}

#[derive(Clone, Debug)]
pub struct Frozen {
    /// The final accounts, catalog and carry of the unclosed day. Its pot is
    /// the carry until the funding is imported.
    pub day: Day,
    pub funding: u64,
    left: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
pub struct Book {
    pub shape: Shape,
    /// The vault and the asset, which cannot be paid.
    pub custody: [Fr; 2],
    pub first_day: u64,
    pub accounts: Vec<Option<Account>>,
    pub carry: u64,
    pub residue: u64,
    pub total: u64,
    pub paid_out: u64,
    pub days: Vec<Day>,
    /// Grants not yet paid, and balance notes.
    pub grants: u128,
    pub balances: u128,
    /// Paid by exits whose accounts or notes only their members know. The
    /// balances above still contain these amounts.
    pub unseen: u64,
    pub frozen: Option<Frozen>,
    /// Day and amount of each funded correction that waits, by decision number.
    pub corrections: BTreeMap<u64, (u64, u64)>,
    decided: BTreeSet<u64>,
}

/// A right used by an exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Right {
    Grant(Grant),
    Balance(u64),
}

struct Turn<'a> {
    day: u64,
    catalog: &'a [Entry],
    backing: Vec<u128>,
    /// Opening balances less earlier accepted slots.
    free: Vec<Option<Account>>,
    last: Vec<u64>,
    seeded: Vec<bool>,
    claimed: Vec<Fr>,
}

impl Book {
    pub fn new(shape: Shape, custody: [Fr; 2], first_day: u64) -> Self {
        Self {
            shape,
            custody,
            first_day,
            accounts: vec![None; shape.members],
            carry: 0,
            residue: 0,
            total: 0,
            paid_out: 0,
            days: vec![],
            grants: 0,
            balances: 0,
            unseen: 0,
            frozen: None,
            corrections: BTreeMap::new(),
            decided: BTreeSet::new(),
        }
    }
    /// The oldest open day.
    pub fn day(&self) -> u64 {
        self.first_day + self.days.len() as u64
    }
    pub fn closed(&self, day: u64) -> Result<&Day> {
        day.checked_sub(self.first_day)
            .and_then(|d| self.days.get(d as usize))
            .ok_or("day is not closed")
    }
    fn active(&self, member: usize) -> bool {
        matches!(self.accounts.get(member), Some(Some(_)))
    }

    /// Pots of closed days without a decision.
    pub fn undecided(&self) -> u128 {
        sum(self.days.iter().filter(|d| !d.settled).map(|d| d.pot))
    }

    /// Everything owed equals everything counted.
    pub fn check(&self) -> Result<()> {
        let accounts: u128 = self.accounts.iter().flatten().map(Account::all).sum();
        let owed = accounts + self.undecided() + self.grants + self.balances;
        let owed = owed + sum([self.carry, self.residue]);
        if owed + u128::from(self.paid_out) != sum([self.total, self.unseen]) {
            return Err("conservation");
        }
        Ok(())
    }

    /// The first reason that applies, or 0, and whether a claim shows its marker.
    fn judge(&self, t: &Turn, slot: &Slot) -> (u64, bool) {
        let (o, shape) = (&slot.order, &self.shape);
        let action = small(o.action).unwrap_or(0);
        let who = small(o.index).unwrap_or(u64::MAX) as usize;
        if !(SEED..=WITHDRAW).contains(&action) || !slot.authorized || !self.active(who) {
            return (1, false);
        }
        let number = small(o.number).filter(|n| *n > t.last[who]);
        if o.day != fr(t.day) || number.is_none() {
            return (2, false);
        }
        let opens = matches!(action, SEED | ENTER);
        let entry = small(o.node).and_then(|n| t.catalog.get(n as usize));
        let least = if opens || action == TRANSFER {
            shape.min_order.max(1)
        } else {
            1
        };
        let Some(amount) = small(o.amount).filter(|a| *a >= least) else {
            return (3, false);
        };
        let fee = if action == ENTER {
            fee(amount, entry)
        } else {
            0
        };
        let minimum = match small(o.minimum) {
            Some(m) if opens => m <= amount - fee,
            m => m == Some(0),
        };
        if !minimum || (action == ENTER && (fee == 0 || fee == amount)) {
            return (3, false);
        }
        let zero = |x: Fr| x == Fr::ZERO;
        let placed = action <= TRANSFER;
        let matches = match entry {
            Some(e) if placed => o.round == fr(e.round) && o.terms == e.record().hash(),
            _ => !placed && zero(o.node) && zero(o.round) && zero(o.terms),
        };
        if !matches {
            return (4, false);
        }
        let node = small(o.node).unwrap_or(0) as usize;
        if let (true, Some(e)) = (opens, entry) {
            let allowed = match action {
                SEED => e.seeder == who as u64 + 1 && t.backing[node] == 0 && !t.seeded[node],
                _ => t.backing[node] > 0,
            };
            if e.phase != 1 || !allowed {
                return (5, false);
            }
        }
        let recipient = small(o.recipient).unwrap_or(u64::MAX) as usize;
        let agreed = self.active(recipient) && (recipient == who || slot.cosigned);
        let named = match action {
            SEED => agreed && entry.is_some_and(|e| e.owner == recipient as u64 + 1),
            TRANSFER => agreed,
            WITHDRAW => true,
            _ => zero(o.recipient),
        };
        if !named {
            return (6, false);
        }
        let held = t.free[who].as_ref().map_or(0, |a| match action {
            SEED | ENTER | WITHDRAW => a.cash,
            REDEEM | TRANSFER => a.lp[node],
            _ => amount,
        });
        if amount > held {
            return (7, false);
        }
        if action == CLAIM {
            let vested = |c: &&Claim| c.real && amount <= c.grant.available(t.day + 1);
            let Some(claim) = slot.claim.as_ref().filter(vested) else {
                return (8, false);
            };
            let used = claim.spent || t.claimed.contains(&claim.marker);
            return (if used { 8 } else { 0 }, true);
        }
        if !zero(o.note) {
            return (8, false);
        }
        let [vault, asset] = self.custody;
        if action == WITHDRAW && !usable(o.recipient, vault, asset) {
            return (9, false);
        }
        (0, false)
    }

    /// Steps 1 to 8 of a close. Leaves the book unchanged on an error.
    pub fn close(&mut self, catalog: &[Entry], input: &Input) -> Result<Closed> {
        let mut next = self.clone();
        let out = next.run(catalog, input)?;
        next.check()?;
        *self = next;
        Ok(out)
    }

    fn run(&mut self, catalog: &[Entry], input: &Input) -> Result<Closed> {
        let shape = self.shape;
        if self.frozen.is_some() {
            return Err("frozen");
        }
        if catalog.len() != shape.nodes
            || input.slots.len() > shape.slots
            || input.forced.len() > shape.forced
            || input.decisions.len() > shape.decisions
            || input.enrolled.len() > shape.refresh
            || input.deposits.len() > shape.deposits
        {
            return Err("capacity");
        }
        let day = self.day();
        let opening = self.accounts.clone();
        let lp = |node: usize| opening.iter().flatten().map(move |a| a.lp[node]);
        let mut turn = Turn {
            day,
            catalog,
            backing: (0..shape.nodes).map(|n| sum(lp(n))).collect(),
            free: opening.clone(),
            last: vec![0; shape.members],
            seeded: vec![false; shape.nodes],
            claimed: vec![],
        };
        let mut out = Closed::default();
        let mut fees = vec![0; shape.nodes];
        let mut tickets = 0;

        for slot in &input.slots {
            let Some(slot) = slot else {
                out.outcomes.push(None);
                continue;
            };
            let (reason, marked) = self.judge(&turn, slot);
            let o = &slot.order;
            let action = small(o.action).filter(|a| (SEED..=WITHDRAW).contains(a));
            let mut outcome = Outcome {
                reason,
                action: action.unwrap_or(0),
                amount: small(o.amount).unwrap_or(0),
                fee: 0,
                marked,
            };
            if reason == 0 {
                let index = |x: Fr| small(x).expect("checked") as usize;
                let (who, node, amount) = (index(o.index), index(o.node), outcome.amount);
                turn.last[who] = index(o.number) as u64;
                let free = turn.free[who].as_mut().expect("active");
                match outcome.action {
                    SEED | ENTER | WITHDRAW => free.cash -= amount,
                    REDEEM | TRANSFER => free.lp[node] -= amount,
                    _ => {}
                }
                let recipient = if outcome.action == TRANSFER {
                    index(o.recipient)
                } else {
                    who
                };
                let own = self.accounts[who].as_mut().expect("active");
                match outcome.action {
                    SEED => {
                        own.cash -= amount;
                        own.lp[node] += amount;
                        turn.seeded[node] = true;
                    }
                    ENTER => {
                        outcome.fee = fee(amount, Some(&catalog[node]));
                        own.cash -= amount;
                        own.lp[node] += amount - outcome.fee;
                        fees[node] += outcome.fee;
                    }
                    REDEEM => {
                        own.lp[node] -= amount;
                        add(&mut own.cash, amount)?;
                    }
                    TRANSFER => {
                        own.lp[node] -= amount;
                        let to = self.accounts[recipient].as_mut().expect("active");
                        add(&mut to.lp[node], amount)?;
                    }
                    CLAIM => {
                        add(&mut own.cash, amount)?;
                        self.grants -= u128::from(amount);
                        turn.claimed
                            .push(slot.claim.as_ref().expect("checked").marker);
                    }
                    _ => {
                        own.cash -= amount;
                        tickets += u128::from(amount);
                    }
                }
            }
            out.outcomes.push(Some(outcome));
        }

        for member in &input.forced {
            let account = self.accounts.get_mut(*member).and_then(Option::as_mut);
            let account = account.ok_or("member is not active")?;
            let amount = to_u64(account.all())?;
            *account = Account::empty(shape.nodes);
            tickets += u128::from(amount);
            out.forced.push(amount);
        }

        for (node, entry) in catalog.iter().enumerate().filter(|(_, e)| e.phase == 3) {
            debug_assert_eq!(entry.node, node as u64);
            for account in self.accounts.iter_mut().flatten() {
                let lp = std::mem::take(&mut account.lp[node]);
                add(&mut account.cash, lp)?;
            }
        }

        out.fees = opening
            .iter()
            .map(|account| {
                let a = account.as_ref()?;
                let part = |n: usize| match turn.backing[n] {
                    0 => 0,
                    all => share(fees[n], a.lp[n], all),
                };
                let amounts = (0..shape.nodes).map(part).collect();
                Some(Grant::new(catalog, day, 0, amounts, 0, shape.no_round))
            })
            .collect();
        let granted = granted(&out.fees);
        self.grants += granted;
        add(&mut self.residue, to_u64(sum(fees) - granted)?)?;

        let pot = input
            .funding
            .checked_add(std::mem::take(&mut self.carry))
            .ok_or("amount above 64 bits")?;
        self.days.push(Day {
            accounts: opening,
            catalog: catalog.to_vec(),
            pot,
            settled: false,
        });

        let mut corrections = 0;
        for d in &input.decisions {
            if self.decided.last().is_some_and(|n| d.number <= *n) {
                return Err("decisions are settled in order");
            }
            corrections += u128::from(d.correction.unwrap_or(0));
            out.awards.push(self.settle(d)?);
        }

        for member in &input.enrolled {
            let account = self.accounts.get_mut(*member).ok_or("position")?;
            account.get_or_insert_with(|| Account::empty(shape.nodes));
        }
        let mut credited = 0;
        for (amount, member) in &input.deposits {
            let account = member.and_then(|m| self.accounts.get_mut(m)?.as_mut());
            out.returned.push(account.is_none());
            if let Some(a) = account {
                add(&mut a.cash, *amount)?;
                credited += u128::from(*amount);
            }
        }

        let total = sum([self.total, input.funding]) + credited + corrections;
        self.total = to_u64(total - tickets)?;
        out.tickets = to_u64(tickets)?;
        Ok(out)
    }

    /// Takes money for a correction. It stays outside the total until the
    /// decision settles.
    pub fn fund_correction(&mut self, number: u64, day: u64, amount: u64) -> Result<()> {
        if self.frozen.is_some() {
            return Err("frozen");
        }
        if !self.closed(day)?.settled {
            return Err("day is not settled");
        }
        if amount == 0 || self.decided.contains(&number) || self.corrections.contains_key(&number) {
            return Err("correction");
        }
        self.corrections.insert(number, (day, amount));
        Ok(())
    }

    /// Settles a decision for a closed day and adds what is left to the carry
    /// and the residue. Imported money is counted by the caller.
    fn settle(&mut self, d: &Decision) -> Result<Grants> {
        let day = self.closed(d.day)?.clone();
        let pot = match (d.correction, day.settled) {
            (None, false) => day.pot,
            (Some(amount), true) => amount,
            (None, true) => return Err("day is already settled"),
            (Some(_), false) => return Err("day is not settled"),
        };
        if !self.decided.insert(d.number) {
            return Err("decision number");
        }
        let funded = self.corrections.remove(&d.number);
        if funded != d.correction.map(|amount| (d.day, amount)) {
            return Err("correction is not funded");
        }
        let at = (d.day - self.first_day) as usize;
        self.days[at].settled = true;
        self.award(d, &day, pot)
    }

    fn award(&mut self, d: &Decision, day: &Day, pot: u64) -> Result<Grants> {
        let shape = self.shape;
        let members = day.accounts.len();
        if d.points.len() != members || d.points.iter().any(|p| *p > u32::MAX.into()) {
            return Err("points");
        }
        let points = |m: usize| {
            if day.accounts[m].is_some() {
                d.points[m]
            } else {
                0
            }
        };
        let all = sum((0..members).map(points));
        let gross = |m: usize| {
            if all == 0 {
                0
            } else {
                share(pot, points(m), all)
            }
        };
        let lp = |m: usize, n: usize| day.accounts[m].as_ref().map_or(0, |a| a.lp[n]);
        let backing: Vec<_> = (0..shape.nodes)
            .map(|n| sum((0..members).map(|m| lp(m, n))))
            .collect();
        let owned = |m: usize| owned(&day.catalog, m);
        let payback = |m: usize| match owned(m) {
            Some(n) if backing[n] > 0 => share(gross(m), day.catalog[n].payback, 10_000),
            _ => 0,
        };
        let payer = |n: usize| (day.catalog[n].owner as usize).checked_sub(1);
        let pools: Vec<_> = (0..shape.nodes)
            .map(|n| payer(n).map_or(0, payback))
            .collect();
        let grants: Grants = (0..members)
            .map(|m| {
                day.accounts[m].as_ref()?;
                let part = |n: usize| match backing[n] {
                    0 => 0,
                    all => share(pools[n], lp(m, n), all),
                };
                let shares = (0..shape.nodes).map(part).collect();
                let days = owned(m).map_or(shape.no_round, |n| day.catalog[n].duration);
                let own = gross(m) - payback(m);
                let settlement = d.number + 1;
                Some(Grant::new(
                    &day.catalog,
                    d.day,
                    settlement,
                    shares,
                    own,
                    days,
                ))
            })
            .collect();
        let used = sum((0..members).map(gross));
        let granted = granted(&grants);
        self.grants += granted;
        add(&mut self.carry, to_u64(u128::from(pot) - used)?)?;
        add(&mut self.residue, to_u64(used - granted)?)?;
        Ok(grants)
    }

    /// `catalog` and `funding` are those of the day that will not close.
    pub fn freeze(&mut self, catalog: &[Entry], funding: u64) -> Result<()> {
        if self.frozen.is_some() {
            return Err("frozen");
        }
        self.frozen = Some(Frozen {
            day: Day {
                accounts: self.accounts.clone(),
                catalog: catalog.to_vec(),
                pot: self.carry,
                settled: false,
            },
            funding,
            left: BTreeSet::new(),
        });
        Ok(())
    }

    /// An award after a freeze, for a closed day or the unclosed one.
    pub fn late(&mut self, d: &Decision) -> Result<Grants> {
        let mut next = self.clone();
        let day = next.day();
        let frozen = next.frozen.as_mut().ok_or("not frozen")?;
        let (imported, out) = if d.day == day {
            if d.correction.is_some() || frozen.day.settled {
                return Err("unclosed day");
            }
            frozen.day.settled = true;
            let imported = std::mem::take(&mut frozen.funding);
            let snapshot = frozen.day.clone();
            let pot = to_u64(sum([snapshot.pot, imported]))?;
            if !next.decided.insert(d.number) {
                return Err("decision number");
            }
            next.carry -= snapshot.pot;
            (imported, next.award(d, &snapshot, pot)?)
        } else {
            (d.correction.unwrap_or(0), next.settle(d)?)
        };
        add(&mut next.total, imported)?;
        next.check()?;
        *self = next;
        Ok(out)
    }

    /// Returns the unclosed day's funding to its payers.
    pub fn refund(&mut self) -> Result<u64> {
        let frozen = self.frozen.as_mut().ok_or("not frozen")?;
        Ok(std::mem::take(&mut frozen.funding))
    }

    fn pay(&mut self, amount: u64) -> Result<()> {
        if amount == 0 || amount > self.total - self.paid_out {
            return Err("amount");
        }
        self.paid_out += amount;
        self.check()
    }

    /// Pays part of a frozen account and returns what is left as a balance note.
    pub fn exit_account(&mut self, member: usize, amount: u64) -> Result<u64> {
        let mut next = self.clone();
        let frozen = next.frozen.as_mut().ok_or("not frozen")?;
        if !frozen.left.insert(member) {
            return Err("spent");
        }
        let account = next.accounts.get_mut(member).and_then(Option::as_mut);
        let account = account.ok_or("member is not active")?;
        let left = to_u64(account.all())?.checked_sub(amount).ok_or("amount")?;
        *account = Account::empty(next.shape.nodes);
        next.balances += u128::from(left);
        next.pay(amount)?;
        *self = next;
        Ok(left)
    }

    /// Pays from notes in the listed order and returns what is left of each.
    pub fn exit_notes(&mut self, rights: &[Right], amount: u64, ended: u64) -> Result<Vec<Right>> {
        let left = take(rights, amount, ended, self.shape.exit_notes)?;
        let mut next = self.clone();
        for (before, after) in rights.iter().zip(&left) {
            let taken = u128::from(before.left() - after.left());
            let held = match before {
                Right::Grant(_) => &mut next.grants,
                Right::Balance(_) => &mut next.balances,
            };
            *held = held.checked_sub(taken).ok_or("more than was granted")?;
        }
        next.pay(amount)?;
        *self = next;
        Ok(left)
    }

    /// An exit seen only from outside.
    pub fn exit_unseen(&mut self, amount: u64) -> Result<()> {
        let mut next = self.clone();
        next.unseen += amount;
        next.pay(amount)?;
        *self = next;
        Ok(())
    }
}

impl Right {
    fn left(&self) -> u64 {
        match self {
            // Every grant is part of a pot or a fee, so it fits.
            Self::Grant(g) => (g.granted() - u128::from(g.paid)) as u64,
            Self::Balance(amount) => *amount,
        }
    }
}

/// Uses rights in the listed order, each in full before the next. Returns what
/// is left of each.
pub fn take(rights: &[Right], amount: u64, ended: u64, most: usize) -> Result<Vec<Right>> {
    if rights.is_empty() || rights.len() > most {
        return Err("number of notes");
    }
    let mut due = amount;
    let mut out = vec![];
    for right in rights {
        let (taken, rest) = match right {
            Right::Grant(g) => {
                let taken = due.min(g.available(ended));
                let paid = g.paid + taken;
                (taken, Right::Grant(Grant { paid, ..g.clone() }))
            }
            Right::Balance(b) => {
                let taken = due.min(*b);
                (taken, Right::Balance(b - taken))
            }
        };
        due -= taken;
        out.push(rest);
    }
    if due > 0 || amount == 0 {
        return Err("amount");
    }
    Ok(out)
}

/// The fee of an entry.
pub fn fee(amount: u64, entry: Option<&Entry>) -> u64 {
    entry.map_or(0, |e| share(amount, e.fee, 10_000))
}

fn granted(grants: &Grants) -> u128 {
    grants.iter().flatten().map(Grant::granted).sum()
}
