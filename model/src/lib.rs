//! Deterministic accounting oracle for synthetic, already authenticated inputs.
//! Identifiers stand for verified subjects and receipts, never credentials.
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap as Map, BTreeSet};

pub const DAY: u64 = 86_400;
pub type Result<T> = std::result::Result<T, &'static str>;
type Id = u32;
type Amount = u64;
type Hash = [u8; 32];
type Balances = Map<Id, Amount>;

pub fn duration(bps: u16) -> Result<u32> {
    if !(800..=2000).contains(&bps) {
        return Err("fee");
    }
    Ok(125 + ((2000 - u32::from(bps)) * 675 + 600) / 1200)
}

fn ratio(pot: Amount, weight: Amount, total: Amount) -> Result<Amount> {
    let q = (u128::from(pot) * u128::from(weight))
        .checked_div(u128::from(total))
        .ok_or("denominator")?;
    q.try_into().map_err(|_| "overflow")
}

fn sum(xs: impl IntoIterator<Item = Amount>) -> Result<Amount> {
    xs.into_iter()
        .try_fold(0u64, |a, b| a.checked_add(b).ok_or("overflow"))
}

fn credit(map: &mut Balances, key: Id, amount: Amount) -> Result<()> {
    let v = map.entry(key).or_default();
    *v = sum([*v, amount])?;
    Ok(())
}

fn debit(map: &mut Balances, key: Id, amount: Amount, error: &'static str) -> Result<()> {
    let v = map.get_mut(&key).ok_or(error)?;
    *v = v.checked_sub(amount).ok_or(error)?;
    if *v == 0 {
        map.remove(&key);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Seeding,
    Open,
    Closing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Round {
    node: Id,
    seed: Id,
    bps: u16,
    phase: Phase,
    lp: Balances,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub enum Action {
    Seed,
    Enter,
    Redeem,
    /// The authenticated recipient, absent when consent was withheld.
    Transfer(Option<Id>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub struct Order {
    pub id: Id,
    pub who: Id,
    pub epoch: Id,
    pub round: Id,
    pub action: Action,
    pub amount: Amount,
    pub expires: u32,
    pub minimum: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    Fee = 1,
    Payback = 2,
    Owner = 3,
}

fn grant_id(
    day: u32,
    node: Id,
    round: Id,
    source: Source,
    who: Id,
    adjustment: Option<Id>,
) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"vault/model/grant/v1");
    for n in [
        who,
        node,
        round,
        day,
        source as u32,
        u32::from(adjustment.is_some()),
        adjustment.unwrap_or(0),
    ] {
        hash.update(u128::from(n).to_be_bytes());
    }
    hash.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: Hash,
    pub who: Id,
    pub amount: Amount,
    pub paid: Amount,
    pub close: u64,
    pub days: u32,
}
impl Grant {
    pub fn vested(&self, clock: u64) -> Result<Amount> {
        let days = u64::from(self.days);
        ratio(
            self.amount,
            (clock.saturating_sub(self.close) / DAY).min(days),
            days,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Eligibility {
    owner: Id,
    round: Option<Id>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    eligible: Map<Id, Eligibility>,
    rounds: Map<Id, Round>,
    budget: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Custody {
    pub deposits: Amount,
    pub funding: Amount,
    pub ledger: Amount,
    pub tickets: Amount,
    pub quarantine: Amount,
    pub actual: Amount,
    pub cash: Amount,
    pub principal: Amount,
    pub pending: Amount,
    pub carry: Amount,
    pub unpaid: Amount,
    pub residue: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Deposit(Id),
    Reward(u32),
    Adjustment(u32, Id),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    day: u32,
    clock: u64,
    payback: u16,
    frozen: bool,
    halted: bool,
    actual: Amount,
    quarantine: Amount,
    receipts: Map<Id, (Purpose, Amount)>,
    deposits: Map<Id, (Id, Amount)>,
    funding: Balances,
    rounds: Map<Id, Round>,
    eligible: Map<Id, Eligibility>,
    used_rounds: BTreeSet<Id>,
    epochs: Map<Id, Id>,
    cash: Balances,
    history: Map<u32, Snapshot>,
    pending: Balances,
    adjustments: BTreeSet<Id>,
    carry: Map<(u32, Option<Id>), Amount>,
    grants: Map<Hash, Grant>,
    residue: Map<(u32, Id, u8, Option<Id>), Amount>,
    spent: BTreeSet<(Id, Id)>,
    claims: Map<(Id, Id), (Id, Hash, Amount)>,
    tickets: Map<(Id, Id), (Id, Amount)>,
}

impl Ledger {
    pub fn new(payback: u16) -> Result<Self> {
        if payback > 10_000 {
            return Err("payback");
        }
        Ok(Self {
            day: 0,
            clock: 0,
            payback,
            frozen: false,
            halted: false,
            actual: 0,
            quarantine: 0,
            receipts: Map::new(),
            deposits: Map::new(),
            funding: Map::new(),
            rounds: Map::new(),
            eligible: Map::new(),
            used_rounds: BTreeSet::new(),
            epochs: Map::new(),
            cash: Map::new(),
            history: Map::new(),
            pending: Map::new(),
            adjustments: BTreeSet::new(),
            carry: Map::new(),
            grants: Map::new(),
            residue: Map::new(),
            spent: BTreeSet::new(),
            claims: Map::new(),
            tickets: Map::new(),
        })
    }
    pub fn custody(&self) -> Result<Custody> {
        let deposits = sum(self.deposits.values().map(|x| x.1))?;
        let funding = sum(self.funding.values().copied())?;
        let cash = sum(self.cash.values().copied())?;
        let principal = sum(self.rounds.values().flat_map(|r| r.lp.values().copied()))?;
        let pending = sum(self.pending.values().copied())?;
        let carry = sum(self.carry.values().copied())?;
        let unpaid = sum(self.grants.values().map(|g| g.amount - g.paid))?;
        let residue = sum(self.residue.values().copied())?;
        let ledger = sum([cash, principal, pending, carry, unpaid, residue])?;
        let tickets = sum(self.tickets.values().map(|x| x.1))?;
        let actual = sum([deposits, funding, ledger, tickets, self.quarantine])?;
        if actual != self.actual {
            return Err("custody");
        }
        Ok(Custody {
            deposits,
            funding,
            ledger,
            tickets,
            quarantine: self.quarantine,
            actual,
            cash,
            principal,
            pending,
            carry,
            unpaid,
            residue,
        })
    }
    // Roll back every rejected transition, including failures in the last assertion.
    fn atomic<T>(&mut self, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut next = self.clone();
        let v = change(&mut next)?;
        next.custody()?;
        *self = next;
        Ok(v)
    }
    fn live(&self) -> Result<()> {
        if self.halted {
            return Err("deficit");
        }
        if self.frozen {
            Err("frozen")
        } else {
            Ok(())
        }
    }
    pub fn position(&self, round: Id, who: Id) -> Amount {
        self.rounds
            .get(&round)
            .and_then(|r| r.lp.get(&who))
            .copied()
            .unwrap_or(0)
    }
    pub fn available(&self, who: Id) -> Amount {
        self.cash.get(&who).copied().unwrap_or(0)
    }
    pub fn epoch(&self, who: Id) -> Id {
        self.epochs.get(&who).copied().unwrap_or(0)
    }
    pub fn rotate(&mut self, who: Id) -> Result<()> {
        let next = self.epoch(who).checked_add(1).ok_or("overflow")?;
        self.epochs.insert(who, next);
        Ok(())
    }
    pub fn reconcile(&mut self, actual: Amount) -> Result<()> {
        if actual < self.actual {
            self.halted = true;
            return Err("deficit");
        }
        let surplus = actual - self.actual;
        self.quarantine = sum([self.quarantine, surplus])?;
        self.actual = actual;
        Ok(())
    }
    fn receive(&mut self, id: Id, purpose: Purpose, amount: Amount) -> Result<()> {
        if let Some(old) = self.receipts.get(&id) {
            return if *old == (purpose, amount) {
                Ok(())
            } else {
                Err("receipt")
            };
        }
        self.live()?;
        if amount == 0 {
            return Err("zero");
        }
        self.atomic(|l| {
            match purpose {
                Purpose::Deposit(who) => {
                    l.deposits.insert(id, (who, amount));
                }
                Purpose::Reward(day) => {
                    if day != l.day {
                        return Err("day");
                    }
                    if l.eligible.is_empty() {
                        return Err("population");
                    }
                    l.funding.insert(id, amount);
                }
                Purpose::Adjustment(day, adjustment) => {
                    if !l.settled(day) {
                        return Err("unsettled");
                    }
                    if l.receipts
                        .values()
                        .any(|(p, _)| matches!(p,Purpose::Adjustment(_,n) if *n==adjustment))
                    {
                        return Err("adjustment");
                    }
                    l.funding.insert(id, amount);
                }
            }
            l.receipts.insert(id, (purpose, amount));
            l.actual = sum([l.actual, amount])?;
            Ok(())
        })
    }
    pub fn deposit(&mut self, id: Id, who: Id, amount: Amount) -> Result<()> {
        self.receive(id, Purpose::Deposit(who), amount)
    }
    pub fn refund(&mut self, id: Id, who: Id, epoch: Id) -> Result<()> {
        self.atomic(|l| {
            if !l.frozen {
                return Err("mode");
            }
            if epoch != l.epoch(who) {
                return Err("epoch");
            }
            let (depositor, amount) = l.deposits.remove(&id).ok_or("deposit")?;
            if depositor != who {
                return Err("depositor");
            }
            l.payout(amount)
        })
    }
    pub fn import(&mut self, id: Id) -> Result<()> {
        self.atomic(|l| {
            l.live()?;
            let (who, x) = l.deposits.remove(&id).ok_or("deposit")?;
            credit(&mut l.cash, who, x)
        })
    }
    pub fn fund(&mut self, id: Id, day: u32, amount: Amount) -> Result<()> {
        self.receive(id, Purpose::Reward(day), amount)
    }
    pub fn adjustment(&mut self, id: Id, day: u32, adjustment: Id, amount: Amount) -> Result<()> {
        self.receive(id, Purpose::Adjustment(day, adjustment), amount)
    }
    fn settled(&self, day: u32) -> bool {
        self.history.get(&day).is_some_and(|s| s.budget > 0) && !self.pending.contains_key(&day)
    }
    fn rewards(&self) -> impl Iterator<Item = Id> + '_ {
        self.funding
            .keys()
            .copied()
            .filter(|id| self.receipts[id].0 == Purpose::Reward(self.day))
    }
    fn editable(&self) -> Result<()> {
        self.live()?;
        if self.rewards().next().is_some() {
            return Err("locked");
        }
        Ok(())
    }
    pub fn register(&mut self, node: Id, owner: Id) -> Result<()> {
        self.editable()?;
        let current = self
            .eligible
            .entry(node)
            .or_insert(Eligibility { owner, round: None });
        if current.owner != owner {
            return Err("owner");
        }
        Ok(())
    }
    pub fn offer(&mut self, node: Id, round: Id, owner: Id, bps: u16, seed: Id) -> Result<()> {
        self.editable()?;
        duration(bps)?;
        if self.eligible.get(&node).is_some_and(|e| e.round.is_some()) {
            return Err("live");
        }
        // Zero denotes absence of an offer in the grant preimage.
        if round == 0 || self.used_rounds.contains(&round) {
            return Err("round");
        }
        self.register(node, owner)?;
        self.eligible.get_mut(&node).ok_or("node")?.round = Some(round);
        self.used_rounds.insert(round);
        self.rounds.insert(
            round,
            Round {
                node,
                seed,
                bps,
                phase: Phase::Seeding,
                lp: Map::new(),
            },
        );
        Ok(())
    }
    pub fn stop(&mut self, round: Id) -> Result<()> {
        self.live()?;
        self.rounds.get_mut(&round).ok_or("round")?.phase = Phase::Closing;
        Ok(())
    }
    pub fn retire(&mut self, round: Id) -> Result<()> {
        self.editable()?;
        let r = self.rounds.get(&round).ok_or("round")?;
        if r.phase != Phase::Closing || !r.lp.is_empty() {
            return Err("encumbered");
        }
        self.eligible.get_mut(&r.node).ok_or("node")?.round = None;
        self.rounds.remove(&round);
        Ok(())
    }
    fn authorize(&self, who: Id, epoch: Id, id: Id) -> Result<()> {
        if self.epoch(who) != epoch {
            return Err("epoch");
        }
        if self.spent.contains(&(who, id)) {
            return Err("replay");
        }
        Ok(())
    }

    /// Slots are already in the authenticated order. Incoming credits never
    /// replenish the opening spend limits in this close.
    pub fn close(
        &mut self,
        day: u32,
        funding: Option<Id>,
        orders: &[Order],
    ) -> Result<Vec<Result<()>>> {
        self.live()?;
        if day != self.day {
            return Err("day");
        }
        if orders.len() > 8 {
            return Err("slots");
        }
        self.atomic(|l| {
            let mut limits = Limits {
                cash: l.cash.clone(),
                lp: l.rounds.iter().map(|(id, r)| (*id, r.lp.clone())).collect(),
                rounds: l.rounds.clone(),
                fees: Map::new(),
            };
            let results = orders.iter().map(|o| l.slot(*o, &mut limits)).collect();
            let opening = &limits.rounds;
            for (round, pot) in limits.fees {
                l.distribute(day, round, &opening[&round], Source::Fee, pot, None)?;
            }
            // The lowest receipt ID anchors all confirmed funding for this day.
            if l.rewards().next() != funding {
                return Err(if funding.is_none() {
                    "unimported"
                } else {
                    "funding"
                });
            }
            l.reserve(limits.rounds)?;
            l.day = day.checked_add(1).ok_or("overflow")?;
            l.clock = DAY * u64::from(l.day);
            Ok(results)
        })
    }
    // Both normal and terminal closes consume this day's complete funding
    // before anyone can spend against the successor or exit principal.
    fn reserve(&mut self, rounds: Map<Id, Round>) -> Result<()> {
        let ids: Vec<_> = self.rewards().collect();
        let mut budget = sum(self.carry.values().copied())?;
        self.carry.clear();
        for id in ids {
            budget = sum([budget, self.funding.remove(&id).ok_or("funding")?])?;
        }
        if budget > 0 {
            self.pending.insert(self.day, budget);
        }
        self.history.insert(
            self.day,
            Snapshot {
                eligible: self.eligible.clone(),
                rounds,
                budget,
            },
        );
        Ok(())
    }
    fn slot(&mut self, o: Order, limits: &mut Limits) -> Result<()> {
        self.authorize(o.who, o.epoch, o.id)?;
        if self.day > o.expires {
            return Err("expired");
        }
        if o.amount == 0 {
            return Err("zero");
        }
        let r = limits.rounds.get(&o.round).ok_or("round")?;
        let next = self.rounds.get_mut(&o.round).ok_or("round")?;
        match o.action {
            Action::Seed | Action::Enter => {
                if r.phase == Phase::Closing {
                    return Err("closed");
                }
                let fee = if o.action == Action::Seed {
                    if next.phase != Phase::Seeding || r.seed != o.who {
                        return Err("seed");
                    }
                    0
                } else {
                    if r.phase != Phase::Open || r.lp.is_empty() {
                        return Err("unseeded");
                    }
                    let fee = ratio(o.amount, u64::from(r.bps), 10000)?;
                    if fee == 0 || fee >= o.amount {
                        return Err("lot");
                    }
                    fee
                };
                let net = o.amount - fee;
                if net < o.minimum {
                    return Err("minimum");
                }
                debit(&mut limits.cash, o.who, o.amount, "cash")?;
                debit(&mut self.cash, o.who, o.amount, "cash")?;
                credit(&mut next.lp, o.who, net)?;
                if fee > 0 {
                    credit(&mut limits.fees, o.round, fee)?;
                }
                next.phase = Phase::Open;
            }
            Action::Transfer(None) => return Err("acceptance"),
            Action::Transfer(Some(_)) | Action::Redeem => {
                if o.amount < o.minimum {
                    return Err("minimum");
                }
                debit(
                    limits.lp.get_mut(&o.round).ok_or("round")?,
                    o.who,
                    o.amount,
                    "lp",
                )?;
                debit(&mut next.lp, o.who, o.amount, "lp")?;
                if let Action::Transfer(Some(to)) = o.action {
                    credit(&mut next.lp, to, o.amount)?;
                } else {
                    credit(&mut self.cash, o.who, o.amount)?;
                }
            }
        }
        self.spent.insert((o.who, o.id));
        Ok(())
    }
}
struct Limits {
    cash: Balances,
    lp: Map<Id, Balances>,
    rounds: Map<Id, Round>,
    fees: Balances,
}

#[cfg(test)]
mod tests;

impl Ledger {
    /// Look up the historical owner award even when a node had no offer.
    pub fn owner_award(&self, day: u32, node: Id, adj: Option<Id>) -> Option<Grant> {
        let e = self.history.get(&day)?.eligible.get(&node)?;
        self.grants
            .get(&grant_id(
                day,
                node,
                e.round.unwrap_or(0),
                Source::Owner,
                e.owner,
                adj,
            ))
            .copied()
    }
    pub fn award(
        &self,
        day: u32,
        round: Id,
        source: Source,
        who: Id,
        adj: Option<Id>,
    ) -> Option<Grant> {
        let r = self.history.get(&day)?.rounds.get(&round)?;
        self.grants
            .get(&grant_id(day, r.node, round, source, who, adj))
            .copied()
    }
    fn issue(&mut self, basis: Basis, who: Id, amount: Amount) -> Result<()> {
        if amount == 0 {
            return Ok(());
        }
        let Basis {
            day,
            round,
            node,
            bps,
            source,
            adj,
        } = basis;
        let id = grant_id(day, node, round, source, who, adj);
        let g = Grant {
            id,
            who,
            amount,
            paid: 0,
            close: (u64::from(day) + 1) * DAY,
            days: bps.map(duration).transpose()?.unwrap_or(800),
        };
        if self.grants.insert(id, g).is_some() {
            return Err("duplicate_grant");
        }
        Ok(())
    }
    fn distribute(
        &mut self,
        day: u32,
        round: Id,
        r: &Round,
        source: Source,
        pot: Amount,
        adj: Option<Id>,
    ) -> Result<()> {
        if pot == 0 {
            return Ok(());
        }
        let supply = sum(r.lp.values().copied())?;
        let mut rest = pot;
        let basis = Basis {
            day,
            round,
            node: r.node,
            bps: Some(r.bps),
            source,
            adj,
        };
        for (&who, &weight) in &r.lp {
            let amount = ratio(pot, weight, supply)?;
            self.issue(basis, who, amount)?;
            rest -= amount;
        }
        if rest > 0 {
            self.residue.insert((day, round, source as u8, adj), rest);
        }
        Ok(())
    }

    /// Call only with a final score vector. Missing and disputed scores remain pending.
    pub fn settle(&mut self, day: u32, points: &[(Id, u32)]) -> Result<()> {
        self.atomic(|l| {
            let amount = l.pending.remove(&day).ok_or("settled")?;
            l.allocate(day, amount, points, None)
        })
    }
    pub fn correct(&mut self, day: u32, id: Id, funding: Id, points: &[(Id, u32)]) -> Result<()> {
        self.atomic(|l| {
            if !l.settled(day) {
                return Err("unsettled");
            }
            if !l.adjustments.insert(id) {
                return Err("adjustment");
            }
            if l.receipts.get(&funding).map(|r| r.0) != Some(Purpose::Adjustment(day, id)) {
                return Err("funding");
            }
            let amount = l.funding.remove(&funding).ok_or("funding")?;
            l.allocate(day, amount, points, Some(id))
        })
    }
    fn allocate(
        &mut self,
        day: u32,
        budget: Amount,
        points: &[(Id, u32)],
        adj: Option<Id>,
    ) -> Result<()> {
        let snapshot = self.history.get(&day).ok_or("history")?.clone();
        if adj.is_none() && snapshot.budget != budget {
            return Err("budget");
        }
        if points
            .iter()
            .map(|p| p.0)
            .ne(snapshot.eligible.keys().copied())
        {
            return Err("population");
        }
        let total = sum(points.iter().map(|(_, score)| u64::from(*score)))?;
        let mut rest = budget;
        for &(node, score) in points {
            if total == 0 {
                break;
            }
            let gross = ratio(budget, u64::from(score), total)?;
            rest -= gross;
            let e = &snapshot.eligible[&node];
            let round = e.round.unwrap_or(0);
            let offer = snapshot.rounds.get(&round);
            let pot = if let Some(r) = offer.filter(|r| !r.lp.is_empty()) {
                let pot = ratio(gross, u64::from(self.payback), 10000)?;
                self.distribute(day, round, r, Source::Payback, pot, adj)?;
                pot
            } else {
                0
            };
            self.issue(
                Basis {
                    day,
                    round,
                    node,
                    bps: offer.map(|r| r.bps),
                    source: Source::Owner,
                    adj,
                },
                e.owner,
                gross - pot,
            )?;
        }
        if rest > 0 {
            self.carry.insert((day, adj), rest);
        }
        Ok(())
    }
    fn payout(&mut self, amount: Amount) -> Result<()> {
        if self.halted {
            return Err("deficit");
        }
        self.actual = self.actual.checked_sub(amount).ok_or("custody")?;
        Ok(())
    }
    pub fn claim(
        &mut self,
        id: Id,
        epoch: Id,
        grant: Hash,
        amount: Amount,
        clock: u64,
    ) -> Result<()> {
        self.atomic(|l| {
            let g = *l.grants.get(&grant).ok_or("grant")?;
            let key = (g.who, id);
            let receipt = (epoch, grant, amount);
            if let Some(old) = l.claims.get(&key) {
                return if *old == receipt {
                    Ok(())
                } else {
                    Err("replay")
                };
            }
            l.authorize(g.who, epoch, id)?;
            if clock < l.clock || (!l.frozen && clock / DAY != u64::from(l.day)) {
                return Err("clock");
            }
            let due = g.vested(clock)?.checked_sub(g.paid).ok_or("clock")?;
            if amount == 0 || amount > due {
                return Err("due");
            }
            l.grants.get_mut(&grant).ok_or("grant")?.paid += amount;
            if l.frozen {
                l.payout(amount)?;
            } else {
                credit(&mut l.cash, g.who, amount)?;
            }
            l.spent.insert(key);
            l.claims.insert(key, receipt);
            l.clock = clock;
            Ok(())
        })
    }
    pub fn ticket(&mut self, id: Id, who: Id, epoch: Id, to: Id, amount: Amount) -> Result<()> {
        self.atomic(|l| {
            l.live()?;
            l.authorize(who, epoch, id)?;
            if amount == 0 {
                return Err("zero");
            }
            debit(&mut l.cash, who, amount, "cash")?;
            l.tickets.insert((who, id), (to, amount));
            l.spent.insert((who, id));
            Ok(())
        })
    }
    pub fn collect(&mut self, who: Id, id: Id, epoch: Id, to: Id) -> Result<()> {
        self.atomic(|l| {
            if epoch != l.epoch(who) {
                return Err("epoch");
            }
            let (dest, amount) = l.tickets.remove(&(who, id)).ok_or("ticket")?;
            if dest != to {
                return Err("destination");
            }
            l.payout(amount)
        })
    }
    pub fn freeze(&mut self) -> Result<()> {
        self.live()?;
        self.atomic(|l| {
            l.reserve(l.rounds.clone())?;
            l.frozen = true;
            Ok(())
        })
    }
    pub fn exit(
        &mut self,
        id: Id,
        who: Id,
        epoch: Id,
        round: Option<Id>,
        amount: Amount,
    ) -> Result<()> {
        self.atomic(|l| {
            if !l.frozen {
                return Err("mode");
            }
            l.authorize(who, epoch, id)?;
            if amount == 0 {
                return Err("zero");
            }
            if let Some(r) = round {
                debit(
                    &mut l.rounds.get_mut(&r).ok_or("round")?.lp,
                    who,
                    amount,
                    "lp",
                )?;
            } else {
                debit(&mut l.cash, who, amount, "cash")?;
            }
            l.spent.insert((who, id));
            l.payout(amount)
        })
    }
}
#[derive(Clone, Copy)]
struct Basis {
    day: u32,
    round: Id,
    node: Id,
    bps: Option<u16>,
    source: Source,
    adj: Option<Id>,
}
