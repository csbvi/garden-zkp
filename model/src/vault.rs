//! The rules with every commitment around them: accounts, notes, keys, markers,
//! records and public statements. All secrets are synthetic.
use crate::encoding::*;
use crate::field::{fr, small, Fr, Result};
use crate::jubjub::{self, Point, Signature};
use crate::leaving::{key_leaves, resized, Batch, Collected, Holding, Left, Public};
use crate::poseidon::pair;
use crate::rules::*;
use crate::text;
use crate::witness;
use ark_ff::AdditiveGroup;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

/// Reproducible values. They are secret only if the seed is.
#[derive(Clone, Debug)]
pub struct Draw {
    seed: Fr,
    count: u64,
}

impl Draw {
    pub fn new(label: &str) -> Self {
        Self::from(crate::field::ascii(label))
    }
    pub fn field(&mut self) -> Fr {
        self.count += 1;
        pair(self.seed, fr(self.count))
    }
    pub fn scalar(&mut self) -> BigUint {
        jubjub::scalar(self.field())
    }
}

impl From<Fr> for Draw {
    fn from(seed: Fr) -> Self {
        Self { seed, count: 0 }
    }
}

/// Everything one member holds for one epoch.
#[derive(Clone, Debug)]
pub struct Member {
    pub index: usize,
    pub nk: Fr,
    pub epoch: u64,
    pub spend: BigUint,
    pub view: BigUint,
    pub recovery: Fr,
}

impl Member {
    pub fn new(index: usize, draw: &mut Draw) -> Self {
        Self {
            index,
            nk: draw.field(),
            epoch: 1,
            spend: draw.scalar(),
            view: draw.scalar(),
            recovery: draw.field(),
        }
    }
    pub fn rotated(&self, draw: &mut Draw) -> Self {
        Self {
            nk: self.nk,
            epoch: self.epoch + 1,
            ..Self::new(self.index, draw)
        }
    }
    pub fn b(&self) -> Fr {
        subject(self.nk).hash()
    }
    pub fn leaf(&self) -> KeyLeaf {
        KeyLeaf {
            index: self.index as u64,
            b: self.b(),
            epoch: self.epoch,
            spend: jubjub::public(&self.spend),
            view: jubjub::public(&self.view),
            recovery: recovery(self.recovery).hash(),
        }
    }
}

/// What an account leaf holds besides the balances.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seal {
    pub b: Fr,
    pub key: Fr,
    pub salt: Fr,
}

#[derive(Clone, Debug)]
pub struct Accounts {
    pub accounts: Vec<Option<Account>>,
    pub seals: Vec<Option<Seal>>,
}

impl Accounts {
    pub fn leaves(&self) -> Vec<Fr> {
        let both = self.accounts.iter().zip(&self.seals).enumerate();
        both.map(|(i, (a, s))| match (a, s) {
            (Some(a), Some(s)) => account(i as u64, s.b, s.key, a.cash, &a.lp, s.salt).hash(),
            _ => Fr::ZERO,
        })
        .collect()
    }
    pub fn root(&self) -> Fr {
        root(&self.leaves(), depth(self.accounts.len()))
    }
}

/// Opens a day's snapshot root.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub opening: Accounts,
    pub catalog: Vec<Entry>,
    pub pot: u64,
    pub salt: Fr,
    pub root: Fr,
}

/// A right and its place in the note tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    Grant(Grant),
    Ticket {
        b: Fr,
        amount: u64,
        destination: Fr,
        sequence: u64,
        slot: u64,
        salt: Fr,
    },
    Balance {
        b: Fr,
        amount: u64,
        salt: Fr,
    },
}

impl Note {
    pub fn record(&self, ctx: Fr) -> Record {
        match self {
            Self::Grant(g) => g.record(ctx),
            Self::Ticket {
                b,
                amount,
                destination,
                sequence,
                slot,
                salt,
            } => ticket(ctx, *b, *amount, *destination, *sequence, *slot, *salt),
            Self::Balance { b, amount, salt } => balance(ctx, *b, *amount, 0, *salt),
        }
    }
    pub fn b(&self) -> Fr {
        match self {
            Self::Grant(g) => g.b,
            Self::Ticket { b, .. } | Self::Balance { b, .. } => *b,
        }
    }
}

/// Where a proof looks up a claimed note.
#[derive(Clone, Debug)]
pub struct Found {
    pub exit: bool,
    pub none: bool,
    pub commitment: Fr,
    pub inner: Vec<Fr>,
    pub outer: Vec<Fr>,
}

/// What a member asks for. The rest of the order follows from the day.
#[derive(Clone, Copy, Debug, Default)]
pub struct Request {
    pub day: u64,
    pub number: u64,
    pub action: u64,
    pub node: usize,
    pub amount: u64,
    pub minimum: u64,
    pub recipient: Fr,
}

/// An order with the openings its slot commits to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    pub order: Order,
    pub opening: Opening,
}

impl Placed {
    /// An order of the member without signatures. `entry` is the catalog entry
    /// of the node, and `note` the position and contents of a claimed grant.
    pub fn new(
        ctx: Fr,
        m: &Member,
        ask: &Request,
        entry: Option<&Entry>,
        note: Option<(u64, &Note)>,
        random: Fr,
    ) -> Self {
        let zero = Fr::ZERO;
        let entry = entry.filter(|_| ask.action <= TRANSFER);
        let grant = note.and_then(|(_, n)| match n {
            Note::Grant(g) => Some(g.clone()),
            _ => None,
        });
        Self {
            order: Order {
                day: fr(ask.day),
                number: fr(ask.number),
                action: fr(ask.action),
                index: fr(m.index as u64),
                epoch: fr(m.epoch),
                node: fr(ask.node as u64),
                round: entry.map_or(zero, |e| fr(e.round)),
                amount: fr(ask.amount),
                minimum: fr(ask.minimum),
                recipient: ask.recipient,
                note: note.map_or(zero, |(_, n)| n.record(ctx).hash()),
                terms: entry.map_or(zero, |e| e.record().hash()),
            },
            opening: Opening {
                sender: None,
                second: None,
                grant,
                position: note.map_or(0, |n| n.0),
                nk: if note.is_some() { m.nk } else { zero },
                random,
            },
        }
    }
    fn signature(&self, ctx: Fr, m: &Member) -> Signature {
        jubjub::sign(&m.spend, self.order.record(ctx).hash())
    }
    pub fn sign(&mut self, ctx: Fr, m: &Member) {
        self.opening.sender = Some(self.signature(ctx, m));
    }
    /// The recipient of a transfer or the owner of a seeded node agrees.
    pub fn cosign(&mut self, ctx: Fr, m: &Member) {
        self.opening.second = Some(self.signature(ctx, m));
    }
    pub fn leaf(&self, ctx: Fr, nodes: usize) -> Fr {
        slot(self.order.record(ctx).hash(), &self.opening, nodes).hash()
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Deposit {
    pub amount: u64,
    #[serde(with = "text")]
    pub target: Fr,
    /// Position and salt, when the operators can open the target.
    #[serde(with = "text")]
    pub opening: Option<(usize, Fr)>,
}

/// A decision with the opening of its score root.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Posted {
    pub decision: Decision,
    #[serde(with = "text")]
    pub basis: Fr,
    #[serde(with = "text")]
    pub salt: Fr,
}

impl Posted {
    pub fn root(&self, ctx: Fr) -> Fr {
        let d = &self.decision;
        scores(ctx, d.day, self.basis, self.salt, &d.points).hash()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Today {
    pub catalog: Vec<Entry>,
    pub funding: u64,
    pub deposits: Vec<Deposit>,
    /// `None` is an empty slot. Ignored on a missed day.
    pub slots: Vec<Option<Placed>>,
    #[serde(with = "text")]
    pub forced: Vec<(usize, Fr)>,
    pub decisions: Vec<Posted>,
    pub missed: bool,
}

/// The published bulletin of a close or a late award.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bulletin {
    #[serde(with = "text")]
    pub attempt: Fr,
    #[serde(with = "text")]
    pub rest: Fr,
    pub points: Vec<Option<Point>>,
    #[serde(with = "text")]
    pub records: Vec<Option<Vec<Fr>>>,
    #[serde(with = "text")]
    pub accounts: Vec<Fr>,
    #[serde(with = "text")]
    pub notes: Vec<Fr>,
    #[serde(with = "text")]
    pub root: Fr,
}

impl Bulletin {
    /// The root of the contents, whatever `root` says.
    pub fn hash(&self) -> Fr {
        let points = |p: &Option<Point>| p.map_or(Fr::ZERO, |p| pair(p.0, p.1));
        let points: Vec<_> = self.points.iter().map(points).collect();
        let sealed = |r: &Option<Vec<Fr>>| r.as_ref().map_or(Fr::ZERO, |r| envelope(r).hash());
        let records: Vec<_> = self.records.iter().map(sealed).collect();
        let tree = |leaves: &[Fr]| match leaves {
            [] => Fr::ZERO,
            leaves => root(leaves, depth(leaves.len())),
        };
        let roots = [&points, &records, &self.accounts, &self.notes].map(|x| tree(x));
        let [points, records, accounts, notes] = roots;
        bulletin(self.attempt, self.rest, points, records, accounts, notes).hash()
    }
}

#[derive(Clone, Debug)]
pub struct Sealed {
    pub public: Close,
    pub statement: Record,
    pub result: Closed,
    pub bulletin: Bulletin,
    pub witness: Value,
}

#[derive(Clone, Debug)]
pub struct Awarded {
    pub public: Award,
    pub statement: Record,
    pub grants: Grants,
    pub bulletin: Bulletin,
    pub witness: Value,
}

/// What a day's scheduled lock fixes.
#[derive(Clone, Debug)]
struct Lock {
    keys: Vec<Option<KeyLeaf>>,
    notes: usize,
    /// Key entries with a lower number were waiting.
    queued: u64,
    empties: Vec<Fr>,
}

/// The state behind the last ledger root.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub accounts: Accounts,
    pub carry: u64,
    pub residue: u64,
    pub salt: Fr,
}

/// Everything the operators hold together.
#[derive(Clone, Debug)]
pub struct Vault {
    pub public: Public,
    pub book: Book,
    pub seals: Vec<Option<Seal>>,
    pub rest_salt: Fr,
    pub snapshots: Vec<Snapshot>,
    pub markers: BTreeSet<Fr>,
    /// The source of every random value of the next close or award.
    pub draw: Draw,
    /// Number and position of each key entry that waits for a close.
    queue: Vec<(u64, usize)>,
    queued: u64,
    locks: BTreeMap<u64, Lock>,
    /// Kept after a freeze.
    last: Option<Checkpoint>,
}

impl Deref for Vault {
    type Target = Public;
    fn deref(&self) -> &Public {
        &self.public
    }
}

impl Vault {
    pub fn new(public: Public, first_day: u64, draw: Draw) -> Self {
        let (shape, custody) = (public.shape, [public.address, public.asset]);
        Self {
            public,
            book: Book::new(shape, custody, first_day),
            seals: vec![None; shape.members],
            rest_salt: Fr::ZERO,
            snapshots: vec![],
            markers: BTreeSet::new(),
            draw,
            queue: vec![],
            queued: 0,
            locks: BTreeMap::new(),
            last: None,
        }
    }
    pub fn accounts(&self) -> Accounts {
        Accounts {
            accounts: self.book.accounts.clone(),
            seals: self.seals.clone(),
        }
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.last.clone().unwrap_or_else(|| Checkpoint {
            accounts: self.accounts(),
            carry: self.book.carry,
            residue: self.book.residue,
            salt: self.rest_salt,
        })
    }
    pub fn holding(&self, member: usize) -> Option<Holding> {
        Some(Holding {
            account: self.book.accounts.get(member)?.clone()?,
            seal: self.seals[member]?,
        })
    }
    pub fn note(&self, position: u64) -> Option<&Note> {
        let (batch, place) = self.split(position);
        self.batches.get(batch)?.notes.get(place)?.as_ref()
    }

    /// Enrols a member or changes their keys. Returns the public statement.
    pub fn keys_changed(&mut self, new: KeyLeaf) -> Result<Record> {
        let index = new.index as usize;
        let old = *self.keys.get(index).ok_or("position")?;
        let expected = old.map_or((new.b, 1), |o| (o.b, o.epoch + 1));
        let live = self.book.frozen.is_none();
        let waits = live && self.queue.iter().any(|(_, m)| *m == index);
        if (new.b, new.epoch) != expected || waits {
            return Err("keys");
        }
        self.public.keys[index] = Some(new);
        if live {
            self.queue.push((self.queued, index));
            self.queued += 1;
        }
        let hash = |l: KeyLeaf| l.record().hash();
        let old = old.map_or(Fr::ZERO, hash);
        Ok(keys(self.ctx, new.index, old, hash(new), new.b, new.epoch))
    }

    /// Fixes the key root, the note root, the key queue and the values of empty
    /// slots for the close of `day`.
    pub fn lock(&mut self, day: u64) {
        let lock = Lock {
            keys: self.keys.clone(),
            notes: self.batches.len(),
            queued: self.queued,
            empties: (0..self.shape.slots).map(|_| self.draw.field()).collect(),
        };
        self.locks.insert(day, lock);
    }

    /// The slot leaves of a locked day.
    pub fn inbox(&self, day: u64, slots: &[Option<Placed>]) -> Result<Vec<Fr>> {
        let lock = self.locks.get(&day).ok_or("the day is not locked")?;
        Ok(self.slot_leaves(lock, &resized(slots, self.shape.slots)))
    }
    fn slot_leaves(&self, lock: &Lock, slots: &[Option<Placed>]) -> Vec<Fr> {
        let leaf = |(s, random): (&Option<Placed>, &Fr)| match s {
            Some(p) => p.leaf(self.ctx, self.shape.nodes),
            None => empty_slot(*random).hash(),
        };
        slots.iter().zip(&lock.empties).map(leaf).collect()
    }

    /// What was at a position when `count` batches had been appended.
    fn find(&self, position: u64, count: usize) -> Found {
        let depths = (self.batch_depth(), self.shape.note_depth);
        // The circuit opens position 0 for one that is too large.
        let inside = position >> (depths.0 + depths.1) == 0;
        let position = if inside { position } else { 0 };
        let leaf = (position >> depths.0) as usize & ((1 << depths.1) - 1);
        let place = position as usize & ((1 << depths.0) - 1);
        let leaves: Vec<_> = self.batches[..count].iter().map(|b| b.leaf).collect();
        let outer = path(&leaves, depths.1, leaf);
        match self.batches[..count].get(leaf) {
            Some(b) => Found {
                exit: b.exit,
                none: false,
                commitment: b.commitments.get(place).copied().unwrap_or(Fr::ZERO),
                inner: path(&b.commitments, depths.0, place),
                outer,
            },
            None => Found {
                exit: false,
                none: true,
                commitment: Fr::ZERO,
                inner: vec![Fr::ZERO; depths.0],
                outer,
            },
        }
    }

    /// Whether a close can carry an order that an active member signed for the
    /// open day. The operators ask before they promise a slot, because one order
    /// that no close can open would cost everyone the day.
    pub fn admits(&self, placed: &Placed) -> Result<()> {
        let places = self.shape.nodes + 1;
        let fits = |g: &Grant| g.durations.len() == places && g.amounts.len() == places;
        if !placed.opening.grant.as_ref().is_none_or(fits) {
            return Err("the claimed note is for another number of nodes");
        }
        if placed.order.day != fr(self.book.day()) {
            return Err("the order is for another day");
        }
        let now = Lock {
            keys: self.keys.clone(),
            notes: self.batches.len(),
            queued: 0,
            empties: vec![],
        };
        let sender = small(placed.order.index).and_then(|i| self.book.accounts.get(i as usize));
        if !matches!(sender, Some(Some(_))) || !self.open(placed, &now).0.authorized {
            return Err("no active member signed the order with the current keys");
        }
        Ok(())
    }

    /// What the operators learn when they open one slot.
    fn open(&self, placed: &Placed, lock: &Lock) -> (Slot, Option<Found>) {
        let (o, opening) = (&placed.order, &placed.opening);
        let message = o.record(self.ctx).hash();
        let key = |x: Fr| small(x).and_then(|i| *lock.keys.get(i as usize)?);
        let signed = |k: Option<KeyLeaf>, s: Option<Signature>| matches!((k, s), (Some(k), Some(s)) if jubjub::verify(k.spend, message, s));
        let sender = key(o.index);
        let claims = o.action == fr(CLAIM);
        let limit = self.batch_depth() + self.shape.note_depth;
        let find = || self.find(opening.position, lock.notes);
        let found = claims.then(find);
        let claim = opening.grant.as_ref().zip(found.as_ref()).map(|(g, f)| {
            let commitment = g.record(self.ctx).hash();
            let marker = mark(opening.nk, commitment).hash();
            Claim {
                real: opening.position >> limit == 0
                    && !f.none
                    && f.commitment == commitment
                    && o.note == commitment
                    && g.b == subject(opening.nk).hash()
                    && sender.is_some_and(|k| k.b == g.b),
                spent: self.markers.contains(&marker),
                grant: g.clone(),
                marker,
            }
        });
        let slot = Slot {
            order: *o,
            authorized: sender.is_some_and(|k| fr(k.epoch) == o.epoch)
                && signed(sender, opening.sender),
            cosigned: signed(key(o.recipient), opening.second),
            claim,
        };
        (slot, found)
    }

    pub fn close(&mut self, today: &Today) -> Result<Sealed> {
        let mut next = self.clone();
        let sealed = next.seal(today)?;
        *self = next;
        Ok(sealed)
    }

    fn seal(&mut self, today: &Today) -> Result<Sealed> {
        let (shape, ctx) = (self.shape, self.ctx);
        let opening = self.accounts();
        let before = (self.book.clone(), self.rest_salt);
        if !self.locks.contains_key(&self.book.day()) {
            self.lock(self.book.day());
        }
        let lock = self.locks.remove(&self.book.day()).expect("locked");
        let (previous_ledger, previous_total) = (self.ledger(), self.book.total);
        let (day, sequence) = (self.book.day(), self.sequence + 1);
        self.public.sequence = sequence;

        let slots = if today.missed {
            vec![]
        } else {
            today.slots.clone()
        };
        let slots = resized(&slots, shape.slots);
        let opened: Vec<_> = slots
            .iter()
            .map(|s| s.as_ref().map(|s| self.open(s, &lock)))
            .collect();
        let leaves = self.slot_leaves(&lock, &slots);

        // Enrolments first, then changes, each in order of arrival.
        let waiting = self.queue.iter().filter(|(n, _)| *n < lock.queued);
        let mut refresh: Vec<_> = waiting.map(|(_, m)| *m).collect();
        refresh.sort_by_key(|m| self.seals[*m].is_some());
        refresh.truncate(shape.refresh);
        self.queue.retain(|(_, m)| !refresh.contains(m));
        // The key queue holds public keys, so the lock's copy is current.
        let refreshed: Vec<_> = refresh
            .iter()
            .map(|i| lock.keys[*i].expect("queued"))
            .collect();
        let deposits = today
            .deposits
            .iter()
            .map(|d| {
                let opens = |(m, salt): &(usize, Fr)| {
                    let new = refreshed.iter().find(|k| k.index == *m as u64).map(|k| k.b);
                    let b = new.or_else(|| Some(self.seals.get(*m)?.as_ref()?.b));
                    b.is_some_and(|b| credit(b, *salt).hash() == d.target)
                };
                (d.amount, d.opening.filter(opens).map(|o| o.0))
            })
            .collect();
        let input = Input {
            funding: today.funding,
            slots: opened
                .iter()
                .map(|s| s.as_ref().map(|s| s.0.clone()))
                .collect(),
            forced: today.forced.iter().map(|f| f.0).collect(),
            decisions: today.decisions.iter().map(|d| d.decision.clone()).collect(),
            enrolled: refresh,
            deposits,
        };
        let result = self.book.close(&today.catalog, &input)?;

        let accounts_root = opening.root();
        let catalog = catalog_root(&today.catalog);
        let snapshot_salt = self.draw.field();
        let pot = self.book.days.last().expect("closed").pot;
        let snapshot_root = snapshot(ctx, day, accounts_root, catalog, pot, snapshot_salt).hash();
        let past: Vec<_> = today
            .decisions
            .iter()
            .map(|d| {
                let at = (d.decision.day - self.book.first_day) as usize;
                self.snapshots.get(at).cloned().ok_or("snapshot")
            })
            .collect::<Result<_>>()?;
        self.snapshots.push(Snapshot {
            opening: opening.clone(),
            catalog: today.catalog.clone(),
            pot,
            salt: snapshot_salt,
            root: snapshot_root,
        });

        let secrets: Vec<_> = (0..shape.refresh).map(|_| self.draw.scalar()).collect();
        let points: Vec<_> = refreshed
            .iter()
            .zip(&secrets)
            .map(|(k, secret)| {
                let key = record_key(k.view.times(secret)).hash();
                let seal = self.seals[k.index as usize].get_or_insert_default();
                (seal.b, seal.key) = (k.b, key);
                Some(jubjub::public(secret))
            })
            .collect();

        let attempt = self.draw.field();
        let unused: Vec<_> = (0..shape.places()).map(|_| self.draw.field()).collect();
        let mut notes: Vec<Option<Note>> = vec![None; shape.places()];
        let sender = |s: usize| {
            let index = small(slots[s].as_ref().expect("order").order.index);
            self.seals[index.expect("accepted") as usize].expect("active")
        };
        let salted = |seal: Seal, place: usize| salt(seal.key, attempt, place as u64).hash();
        let per_member = 1 + shape.decisions;
        self.place(&mut notes, &result.fees, 0, attempt);
        for (r, grants) in result.awards.iter().enumerate() {
            self.place(&mut notes, grants, 1 + r, attempt);
        }
        let offset = shape.members * per_member;
        for (s, outcome) in result.outcomes.iter().enumerate() {
            let Some(outcome) = outcome.as_ref().filter(|o| o.reason == 0) else {
                continue;
            };
            let place = offset + 2 * s;
            if outcome.action == CLAIM {
                let g = &opened[s].as_ref().expect("order").0;
                let g = &g.claim.as_ref().expect("claim").grant;
                notes[place] = Some(Note::Grant(Grant {
                    paid: g.paid + outcome.amount,
                    salt: salted(sender(s), place),
                    ..g.clone()
                }));
            }
            if outcome.action == WITHDRAW {
                notes[place + 1] = Some(Note::Ticket {
                    b: sender(s).b,
                    amount: outcome.amount,
                    destination: slots[s].as_ref().expect("order").order.recipient,
                    sequence,
                    slot: place as u64 + 1,
                    salt: salted(sender(s), place + 1),
                });
            }
        }
        for (f, ((member, destination), amount)) in
            today.forced.iter().zip(&result.forced).enumerate()
        {
            let place = offset + 2 * shape.slots + f;
            let seal = self.seals[*member].expect("active");
            notes[place] = (*amount > 0).then(|| Note::Ticket {
                b: seal.b,
                amount: *amount,
                destination: *destination,
                sequence,
                slot: place as u64,
                salt: salted(seal, place),
            });
        }
        let commitments = commitments(ctx, &notes, &unused);
        let batch_root = root(&commitments, self.batch_depth());
        let past_leaves: Vec<_> = self.batches[..lock.notes].iter().map(|b| b.leaf).collect();
        let note_root = root(&past_leaves, shape.note_depth);
        let batch_depth = self.batch_depth();
        let added = Batch::new(false, commitments.clone(), notes, batch_depth);
        self.public.batches.push(added);

        for (i, seal) in self.seals.iter_mut().enumerate() {
            if let Some(s) = seal {
                s.salt = salt(s.key, attempt, (shape.places() + i) as u64).hash();
            }
        }
        self.rest_salt = self.draw.field();
        self.public.accounts = self.accounts().leaves();
        self.public.rest = rest(self.book.carry, self.book.residue, self.rest_salt).hash();

        let kind = 1 + u64::from(today.missed);
        let records: Vec<_> = (0..shape.members)
            .map(|m| {
                let seal = self.seals[m]?;
                let words = self.plaintext(m, today, &slots, &result);
                let nonce = record_nonce(sequence, kind);
                Some(encrypt(&words, [seal.key, attempt], nonce))
            })
            .collect();
        let bulletin = self.publish(
            attempt,
            resized(&points, shape.refresh),
            records,
            commitments,
        );

        let fillers: Vec<_> = (0..shape.slots).map(|_| self.draw.field()).collect();
        let markers: Vec<_> = (0..shape.slots)
            .map(|s| {
                let marked = result.outcomes[s].as_ref().is_some_and(|o| o.marked);
                match opened[s].as_ref().and_then(|o| o.0.claim.as_ref()) {
                    Some(c) if marked => c.marker,
                    _ => filler(ctx, sequence, s as u64, fillers[s]).hash(),
                }
            })
            .collect();
        let spent = markers.iter().map(|m| self.markers.contains(m)).collect();
        self.markers.extend(&markers);

        let live = |x: Fr| if today.missed { Fr::ZERO } else { x };
        let public = Close {
            sequence,
            day,
            tickets: result.tickets,
            returned: resized(&result.returned, shape.deposits),
            spent,
            previous_total,
            funding: today.funding,
            next_total: self.book.total,
            previous_ledger,
            catalog,
            keys: live(root(&key_leaves(&lock.keys), depth(shape.members))),
            inbox: live(root(&leaves, depth(shape.slots))),
            notes: live(note_root),
            next_ledger: self.ledger(),
            batch: batch_root,
            snapshot: snapshot_root,
            bulletin: bulletin.root,
            deposits: resized(
                &today
                    .deposits
                    .iter()
                    .map(|d| (d.amount, d.target))
                    .collect::<Vec<_>>(),
                shape.deposits,
            ),
            refresh: resized(
                &refreshed
                    .iter()
                    .map(|k| Refresh {
                        index: k.index + 1,
                        b: k.b,
                        view: [k.view.0, k.view.1],
                    })
                    .collect::<Vec<_>>(),
                shape.refresh,
            ),
            forced: resized(
                &today
                    .forced
                    .iter()
                    .map(|f| (f.0 as u64 + 1, f.1))
                    .collect::<Vec<_>>(),
                shape.forced,
            ),
            decisions: resized(
                &today
                    .decisions
                    .iter()
                    .zip(&past)
                    .map(|(d, s)| Decided {
                        number: d.decision.number + 1,
                        day: d.decision.day,
                        kind: d.decision.correction.is_some().into(),
                        correction: d.decision.correction.unwrap_or(0),
                        snapshot: s.root,
                        scores: d.root(ctx),
                    })
                    .collect::<Vec<_>>(),
                shape.decisions,
            ),
            markers,
        };
        let statement = public.statement(ctx, kind);
        let witness = witness::close(&witness::Source {
            vault: self,
            before: &before.0,
            rest_salts: [before.1, self.rest_salt],
            opening: &opening,
            keys: &lock.keys,
            today,
            slots: &slots,
            empties: &lock.empties,
            found: &opened
                .iter()
                .map(|s| s.as_ref().and_then(|s| s.1.clone()))
                .collect::<Vec<_>>(),
            fillers: &fillers,
            past: &past,
            snapshot_salt,
            exchange: &secrets,
            input: &input,
            attempt,
            unused: &unused,
            public: &public,
            statement: statement.hash(),
        });
        Ok(Sealed {
            public,
            statement,
            result,
            bulletin,
            witness,
        })
    }

    /// Fills one place per position.
    fn place(&self, notes: &mut [Option<Note>], grants: &Grants, round: usize, attempt: Fr) {
        for (m, grant) in grants.iter().enumerate() {
            let place = m * (1 + self.shape.decisions) + round;
            notes[place] = grant.as_ref().map(|g| {
                let seal = self.seals[m].expect("active members stay active");
                Note::Grant(Grant {
                    b: seal.b,
                    salt: salt(seal.key, attempt, place as u64).hash(),
                    ..g.clone()
                })
            });
        }
    }

    fn publish(
        &self,
        attempt: Fr,
        points: Vec<Option<Point>>,
        records: Vec<Option<Vec<Fr>>>,
        notes: Vec<Fr>,
    ) -> Bulletin {
        let mut out = Bulletin {
            attempt,
            rest: self.rest,
            points,
            records,
            accounts: self.accounts.clone(),
            notes,
            root: Fr::ZERO,
        };
        out.root = out.hash();
        out
    }

    /// The words of one member's record.
    fn plaintext(
        &self,
        member: usize,
        today: &Today,
        slots: &[Option<Placed>],
        result: &Closed,
    ) -> Vec<Fr> {
        let shape = self.shape;
        let account = self.book.accounts[member].as_ref().expect("active");
        let amounts = |g: Option<&Grants>| match g.and_then(|g| g[member].as_ref()) {
            Some(g) => g.amounts.clone(),
            None => vec![0; shape.nodes + 1],
        };
        let mut values = vec![account.cash];
        values.extend(&account.lp);
        values.extend(&amounts(Some(&result.fees))[..shape.nodes]);
        for r in 0..shape.decisions {
            values.extend(amounts(result.awards.get(r)));
        }
        let mut words = triples(&values);
        for (s, outcome) in slots.iter().zip(&result.outcomes) {
            let own = |p: &&Placed| p.order.index == fr(member as u64);
            let (first, second) = match (s.as_ref().filter(own), outcome) {
                (Some(p), Some(o)) => {
                    let second = match o.action {
                        WITHDRAW => p.order.recipient,
                        CLAIM => p.order.note,
                        _ => Fr::ZERO,
                    };
                    (triples(&[o.action, o.reason, o.amount])[0], second)
                }
                _ => (Fr::ZERO, Fr::ZERO),
            };
            words.extend([first, second]);
        }
        let mut forced = today.forced.iter().zip(&result.forced);
        words.extend(match forced.find(|(f, _)| f.0 == member) {
            Some((f, amount)) => [triples(&[LEAVE, 0, *amount])[0], f.1],
            None => [Fr::ZERO; 2],
        });
        pad(words)
    }

    pub fn freeze(&mut self, catalog: &[Entry], funding: u64) -> Result<()> {
        self.book.freeze(catalog, funding)?;
        self.last = Some(self.checkpoint());
        self.queue.clear();
        self.locks.clear();
        Ok(())
    }

    /// Funds a correction at `time`, in seconds, while admission is open.
    pub fn fund_correction(&mut self, posted: &Posted, time: u64) -> Result<()> {
        let start = self.book.day() * self.settings.get("clock.day");
        if !(start..start + self.settings.get("clock.admission_end")).contains(&time) {
            return Err("admission is closed");
        }
        let d = &posted.decision;
        let amount = d.correction.ok_or("not a correction")?;
        self.book.fund_correction(d.number, d.day, amount)
    }

    pub fn late(&mut self, posted: &Posted) -> Result<Awarded> {
        let (shape, ctx) = (self.shape, self.ctx);
        let d = &posted.decision;
        let unclosed = d.day == self.book.day();
        let mut book = self.book.clone();
        let grants = book.late(d)?;
        let frozen = self.book.frozen.as_ref().ok_or("not frozen")?;
        let last = self.checkpoint();
        let (past, funding) = if unclosed {
            let past = Snapshot {
                opening: last.accounts.clone(),
                catalog: frozen.day.catalog.clone(),
                pot: 0,
                salt: Fr::ZERO,
                root: Fr::ZERO,
            };
            (past, frozen.funding)
        } else {
            let at = (d.day - self.book.first_day) as usize;
            (self.snapshots[at].clone(), 0)
        };
        let (attempt, kind) = (self.draw.field(), 7 + u64::from(d.correction.is_some()));
        let mut notes = vec![None; shape.places()];
        self.place(&mut notes, &grants, 1, attempt);
        let unused: Vec<_> = notes.iter().map(|_| self.draw.field()).collect();
        let commitments = commitments(ctx, &notes, &unused);
        let records = (0..shape.members)
            .map(|m| {
                let seal = self.seals[m]?;
                let mut values = vec![0; 1 + 2 * shape.nodes];
                match &grants[m] {
                    Some(g) => values.extend(&g.amounts),
                    None => values.extend(vec![0; shape.nodes + 1]),
                }
                values.resize(1 + 2 * shape.nodes + shape.decisions * (shape.nodes + 1), 0);
                let mut words = triples(&values);
                words.resize(words.len() + 2 * shape.slots + 2, Fr::ZERO);
                let nonce = record_nonce(d.number, kind);
                Some(encrypt(&pad(words), [seal.key, attempt], nonce))
            })
            .collect();
        let bulletin = self.publish(attempt, vec![], records, commitments.clone());
        let public = Award {
            kind,
            number: d.number,
            day: d.day,
            scores: posted.root(ctx),
            snapshot: past.root,
            ledger: self.ledger(),
            catalog: catalog_root(&past.catalog),
            funding,
            correction: d.correction.unwrap_or(0),
            batch: root(&commitments, self.batch_depth()),
            bulletin: bulletin.root,
        };
        let statement = public.statement(ctx);
        let witness = witness::award(
            &public, &statement, ctx, &past, &last, posted, attempt, &unused,
        );
        let batch_depth = self.batch_depth();
        let added = Batch::new(false, commitments, notes, batch_depth);
        self.public.batches.push(added);
        self.book = book;
        Ok(Awarded {
            statement,
            witness,
            public,
            grants,
            bulletin,
        })
    }

    /// Marks rights as used, once each.
    fn spend(&mut self, markers: &[Fr]) -> Result<()> {
        let used: Vec<_> = markers.iter().filter(|m| **m != Fr::ZERO).collect();
        let new: BTreeSet<_> = used.iter().copied().copied().collect();
        if new.len() != used.len() || !new.is_disjoint(&self.markers) {
            return Err("spent");
        }
        self.markers.extend(new);
        Ok(())
    }

    /// Source 1: the whole account, after a freeze.
    pub fn exit_account(&mut self, m: &Member, amount: u64, clock: u64, to: Fr) -> Result<Left> {
        let mut next = self.clone();
        next.book.exit_account(m.index, amount)?;
        let holding = self.holding(m.index).ok_or("member is not active")?;
        let left = self.public.exit_account(m, &holding, amount, clock, to)?;
        next.spend(&left.public.markers)?;
        let batch = self.remainder(&left.public.commitments, &left.remainder);
        next.public.batches.extend(batch);
        *self = next;
        Ok(left)
    }

    /// Source 2: up to `exit_notes` grant or balance notes.
    pub fn exit_notes(
        &mut self,
        m: &Member,
        positions: &[u64],
        amount: u64,
        clock: u64,
        to: Fr,
    ) -> Result<Left> {
        let own = |p: &u64| {
            let note = self.note(*p).filter(|n| n.b() == m.b());
            note.map(|n| (*p, n.clone())).ok_or("note")
        };
        let rights: Vec<_> = positions.iter().map(own).collect::<Result<_>>()?;
        let left = self.public.exit_notes(m, &rights, amount, clock, to)?;
        let mut next = self.clone();
        let held: Vec<_> = rights.iter().map(|r| r.1.right()).collect::<Result<_>>()?;
        let ended = clock / self.settings.get("clock.day");
        next.book.exit_notes(&held, amount, ended)?;
        next.spend(&left.public.markers)?;
        let batch = self.remainder(&left.public.commitments, &left.remainder);
        next.public.batches.extend(batch);
        *self = next;
        Ok(left)
    }

    /// An exit as the operators see it, with the commitments it left.
    pub fn exit_unseen(&mut self, amount: u64, commitments: &[Fr]) -> Result<()> {
        self.book.exit_unseen(amount)?;
        let batch = self.remainder(commitments, &[]);
        self.public.batches.extend(batch);
        Ok(())
    }

    /// Pays a ticket.
    pub fn collect(&mut self, m: &Member, position: u64) -> Result<Collected> {
        let note = self.note(position).filter(|n| n.b() == m.b());
        let paid = self.public.collect(m, position, note.ok_or("note")?)?;
        self.spend(&[paid.marker])?;
        Ok(paid)
    }
}

/// Records are encrypted in whole blocks of three words.
fn pad(mut words: Vec<Fr>) -> Vec<Fr> {
    words.resize(words.len().next_multiple_of(3), Fr::ZERO);
    words
}

fn commitments(ctx: Fr, notes: &[Option<Note>], unused: &[Fr]) -> Vec<Fr> {
    notes
        .iter()
        .zip(unused)
        .map(|(n, random)| match n {
            Some(n) => n.record(ctx).hash(),
            None => dummy(*random).hash(),
        })
        .collect()
}
