//! The rules with every commitment around them: accounts, notes, keys, markers,
//! records and public statements. All secrets are synthetic.
use crate::encoding::*;
use crate::field::{fr, small, Fr, Result};
use crate::jubjub::{self, Point, Signature};
use crate::poseidon::pair;
use crate::rules::*;
use crate::witness;
use ark_ff::AdditiveGroup;
use num_bigint::BigUint;
use serde_json::Value;
use std::collections::BTreeSet;

/// Reproducible synthetic values. Never use them as secrets.
#[derive(Clone, Debug)]
pub struct Draw {
    seed: Fr,
    count: u64,
}

impl Draw {
    pub fn new(label: &str) -> Self {
        Self {
            seed: crate::field::ascii(label),
            count: 0,
        }
    }
    pub fn field(&mut self) -> Fr {
        self.count += 1;
        pair(self.seed, fr(self.count))
    }
    pub fn scalar(&mut self) -> BigUint {
        jubjub::scalar(self.field())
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

/// One appended leaf of the note tree.
#[derive(Clone, Debug)]
pub struct Batch {
    pub exit: bool,
    pub commitments: Vec<Fr>,
    pub notes: Vec<Option<Note>>,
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

/// An order with the openings its slot commits to.
#[derive(Clone, Debug)]
pub struct Placed {
    pub order: Order,
    pub opening: Opening,
}

#[derive(Clone, Copy, Debug)]
pub struct Deposit {
    pub amount: u64,
    pub target: Fr,
    /// Position and salt, when the operators can open the target.
    pub opening: Option<(usize, Fr)>,
}

/// A decision with the opening of its score root.
#[derive(Clone, Debug)]
pub struct Posted {
    pub decision: Decision,
    pub basis: Fr,
    pub salt: Fr,
}

impl Posted {
    pub fn root(&self, ctx: Fr) -> Fr {
        let d = &self.decision;
        scores(ctx, d.day, self.basis, self.salt, &d.points).hash()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Today {
    pub catalog: Vec<Entry>,
    pub funding: u64,
    pub deposits: Vec<Deposit>,
    /// `None` is an empty slot. Ignored on a missed day.
    pub slots: Vec<Option<Placed>>,
    pub forced: Vec<(usize, Fr)>,
    pub decisions: Vec<Posted>,
    pub missed: bool,
}

/// The published bulletin of a close or a late award.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bulletin {
    pub attempt: Fr,
    pub rest: Fr,
    pub points: Vec<Option<Point>>,
    pub records: Vec<Option<Vec<Fr>>>,
    pub accounts: Vec<Fr>,
    pub notes: Vec<Fr>,
    pub root: Fr,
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
}

#[derive(Clone, Debug)]
struct Lock {
    keys: Vec<Option<KeyLeaf>>,
    notes: usize,
    queue: usize,
}

#[derive(Clone, Debug)]
pub struct Vault {
    pub chain: Fr,
    pub address: Fr,
    pub asset: Fr,
    pub rules: Fr,
    pub ctx: Fr,
    pub book: Book,
    pub sequence: u64,
    pub seals: Vec<Option<Seal>>,
    pub rest_salt: Fr,
    pub keys: Vec<Option<KeyLeaf>>,
    pub batches: Vec<Batch>,
    pub snapshots: Vec<Snapshot>,
    pub markers: BTreeSet<Fr>,
    /// Positions waiting for a new record key.
    queue: Vec<usize>,
    lock: Option<Lock>,
    /// What the last close committed to, kept after a freeze.
    last: Option<Checkpoint>,
    clock: Clock,
    draw: Draw,
}

/// Seconds.
#[derive(Clone, Copy, Debug)]
struct Clock {
    day: u64,
    admission_end: u64,
}

/// The state behind one ledger root.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub accounts: Accounts,
    pub rest: Fr,
    pub ledger: Fr,
}

/// An exit or a forced exit request.
#[derive(Clone, Debug)]
pub struct Left {
    pub public: Exit,
    pub signature: Signature,
    pub statement: Record,
    /// What stays, by right.
    pub remainder: Vec<Option<Note>>,
}

fn resized<T: Clone + Default>(xs: &[T], n: usize) -> Vec<T> {
    let mut xs = xs.to_vec();
    xs.resize(n, T::default());
    xs
}

impl Vault {
    pub fn new(shape: Shape, clock: &str, first_day: u64) -> Self {
        let mut draw = Draw::new("vault");
        // Public addresses are below 2²⁵¹.
        let mut address = || fr(small_part(draw.field()));
        let (chain, address, asset) = (crate::field::ascii("SN_SEPOLIA"), address(), address());
        let rules = rules(clock).hash();
        let seconds = |name: &str| profile()["clocks"][clock][name].as_u64().expect("clock");
        Self {
            chain,
            address,
            asset,
            rules,
            ctx: context(chain, address, asset, rules).hash(),
            book: Book::new(shape, [address, asset], first_day),
            sequence: 0,
            seals: vec![None; shape.members],
            rest_salt: Fr::ZERO,
            keys: vec![None; shape.members],
            batches: vec![],
            snapshots: vec![],
            markers: BTreeSet::new(),
            queue: vec![],
            lock: None,
            last: None,
            clock: Clock {
                day: seconds("day"),
                admission_end: seconds("admission_end"),
            },
            draw,
        }
    }
    pub fn shape(&self) -> Shape {
        self.book.shape
    }
    pub fn batch_depth(&self) -> usize {
        depth(self.shape().places())
    }
    pub fn accounts(&self) -> Accounts {
        Accounts {
            accounts: self.book.accounts.clone(),
            seals: self.seals.clone(),
        }
    }
    pub fn rest(&self) -> Fr {
        rest(self.book.carry, self.book.residue, self.rest_salt).hash()
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.last.clone().unwrap_or_else(|| {
            let (accounts, rest) = (self.accounts(), self.rest());
            Checkpoint {
                ledger: ledger(accounts.root(), rest).hash(),
                accounts,
                rest,
            }
        })
    }
    pub fn ledger(&self) -> Fr {
        self.checkpoint().ledger
    }
    pub fn key_root(&self) -> Fr {
        key_root(&self.keys)
    }
    pub fn note_root(&self) -> Fr {
        self.root_of(self.batches.len())
    }
    fn note_leaves(&self, count: usize) -> Vec<Fr> {
        let leaf = |b: &Batch| {
            let inner = root(&b.commitments, self.batch_depth());
            if b.exit {
                exit_batch(inner).hash()
            } else {
                batch(inner).hash()
            }
        };
        self.batches[..count].iter().map(leaf).collect()
    }
    fn root_of(&self, count: usize) -> Fr {
        root(&self.note_leaves(count), self.shape().note_depth)
    }
    pub fn note(&self, position: u64) -> Option<&Note> {
        let batch = self
            .batches
            .get((position >> self.batch_depth()) as usize)?;
        let place = position & ((1 << self.batch_depth()) - 1);
        batch.notes.get(place as usize)?.as_ref()
    }
    pub fn position(&self, batch: usize, place: usize) -> u64 {
        ((batch as u64) << self.batch_depth()) + place as u64
    }

    /// Enrols a member or changes their keys. Returns the public statement.
    pub fn keys_changed(&mut self, member: &Member) -> Result<Record> {
        let slot = self.keys.get_mut(member.index).ok_or("position")?;
        let (new, old) = (member.leaf(), slot.replace(member.leaf()));
        let expected = old.map_or((new.b, 1), |o| (o.b, o.epoch + 1));
        if (new.b, new.epoch) != expected || self.queue.contains(&member.index) {
            *slot = old;
            return Err("keys");
        }
        if self.book.frozen.is_none() {
            self.queue.push(member.index);
        }
        let hash = |l: KeyLeaf| l.record().hash();
        let old = old.map_or(Fr::ZERO, hash);
        Ok(keys(self.ctx, new.index, old, hash(new), new.b, new.epoch))
    }

    /// Fixes the key root, the note root and the key queue of the next close.
    pub fn lock(&mut self) {
        self.lock = Some(Lock {
            keys: self.keys.clone(),
            notes: self.batches.len(),
            queue: self.queue.len(),
        });
    }

    fn find(&self, position: u64, count: usize) -> Found {
        let depths = (self.batch_depth(), self.shape().note_depth);
        let leaf = (position >> depths.0) as usize & ((1 << depths.1) - 1);
        let place = position as usize & ((1 << depths.0) - 1);
        let outer = path(&self.note_leaves(count), depths.1, leaf);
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

    /// What the operators learn when they open one slot.
    fn open(&self, placed: &Placed, lock: &Lock) -> (Slot, Option<Found>) {
        let (o, opening) = (&placed.order, &placed.opening);
        let message = o.record(self.ctx).hash();
        let key = |x: Fr| small(x).and_then(|i| *lock.keys.get(i as usize)?);
        let signed = |k: Option<KeyLeaf>, s: Option<Signature>| matches!((k, s), (Some(k), Some(s)) if jubjub::verify(k.spend, message, s));
        let sender = key(o.index);
        let claims = o.action == fr(CLAIM);
        let limit = self.batch_depth() + self.shape().note_depth;
        let found = claims.then(|| self.find(opening.position, lock.notes));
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
        let (shape, ctx) = (self.shape(), self.ctx);
        let opening = self.accounts();
        let before = (self.book.clone(), self.rest_salt);
        if self.lock.is_none() {
            self.lock();
        }
        let lock = self.lock.take().expect("locked");
        let (previous_ledger, previous_total) = (self.ledger(), self.book.total);
        let (day, sequence) = (self.book.day(), self.sequence + 1);
        self.sequence = sequence;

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
        let empties: Vec<_> = (0..shape.slots).map(|_| self.draw.field()).collect();
        let leaves: Vec<_> = slots
            .iter()
            .zip(&empties)
            .map(|(s, random)| match s {
                Some(p) => slot(p.order.record(ctx).hash(), &p.opening, shape.nodes).hash(),
                None => empty_slot(*random).hash(),
            })
            .collect();

        let refresh: Vec<_> = self.queue[..lock.queue]
            .iter()
            .copied()
            .take(shape.refresh)
            .collect();
        self.queue.drain(..refresh.len());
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
        let note_root = self.root_of(lock.notes);
        self.batches.push(Batch {
            exit: false,
            commitments: commitments.clone(),
            notes,
        });

        for (i, seal) in self.seals.iter_mut().enumerate() {
            if let Some(s) = seal {
                s.salt = salt(s.key, attempt, (shape.places() + i) as u64).hash();
            }
        }
        self.rest_salt = self.draw.field();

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
            keys: live(key_root(&lock.keys)),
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
            empties: &empties,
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
            let place = m * (1 + self.shape().decisions) + round;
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
        let last = self.checkpoint();
        let accounts = last.accounts.leaves();
        let k_leaves: Vec<_> = points
            .iter()
            .map(|p| p.map_or(Fr::ZERO, |p| pair(p.0, p.1)))
            .collect();
        let hash = |r: &Option<Vec<Fr>>| r.as_ref().map_or(Fr::ZERO, |r| envelope(r).hash());
        let record_leaves: Vec<_> = records.iter().map(hash).collect();
        let k_root = if points.is_empty() {
            Fr::ZERO
        } else {
            root(&k_leaves, depth(points.len()))
        };
        let members = depth(self.shape().members);
        let hashed = bulletin(
            attempt,
            last.rest,
            k_root,
            root(&record_leaves, members),
            root(&accounts, members),
            root(&notes, self.batch_depth()),
        );
        Bulletin {
            attempt,
            rest: last.rest,
            points,
            records,
            accounts,
            notes,
            root: hashed.hash(),
        }
    }

    /// The words of one member's record.
    fn plaintext(
        &self,
        member: usize,
        today: &Today,
        slots: &[Option<Placed>],
        result: &Closed,
    ) -> Vec<Fr> {
        let shape = self.shape();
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
        Ok(())
    }

    /// Funds a correction at `time`, in seconds, while admission is open.
    pub fn fund_correction(&mut self, posted: &Posted, time: u64) -> Result<()> {
        let start = self.book.day() * self.clock.day;
        if !(start..start + self.clock.admission_end).contains(&time) {
            return Err("admission is closed");
        }
        let d = &posted.decision;
        let amount = d.correction.ok_or("not a correction")?;
        self.book.fund_correction(d.number, d.day, amount)
    }

    pub fn late(&mut self, posted: &Posted) -> Result<Awarded> {
        let (shape, ctx) = (self.shape(), self.ctx);
        let d = &posted.decision;
        let unclosed = d.day == self.book.day();
        let mut book = self.book.clone();
        let grants = book.late(d)?;
        let frozen = self.book.frozen.as_ref().ok_or("not frozen")?;
        let (snapshot, catalog, funding) = if unclosed {
            (Fr::ZERO, &frozen.day.catalog, frozen.funding)
        } else {
            let s = &self.snapshots[(d.day - self.book.first_day) as usize];
            (s.root, &s.catalog, 0)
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
            snapshot,
            ledger: self.ledger(),
            catalog: catalog_root(catalog),
            funding,
            correction: d.correction.unwrap_or(0),
            batch: root(&commitments, self.batch_depth()),
            bulletin: bulletin.root,
        };
        self.batches.push(Batch {
            exit: false,
            commitments,
            notes,
        });
        self.book = book;
        Ok(Awarded {
            statement: public.statement(ctx),
            public,
            grants,
            bulletin,
        })
    }

    fn signed(&self, member: &Member, public: Exit, remainder: Vec<Option<Note>>) -> Left {
        let message = public.message(self.ctx).hash();
        Left {
            signature: jubjub::sign(&member.spend, message),
            statement: public.statement(self.ctx),
            public,
            remainder,
        }
    }

    fn exit(&self, source: u64, clock: u64, markers: &[Fr], amount: u64, to: Fr) -> Exit {
        Exit {
            source,
            ledger: Fr::ZERO,
            sequence: 0,
            notes: Fr::ZERO,
            keys: self.key_root(),
            clock,
            markers: resized(markers, self.shape().exit_notes),
            amount,
            destination: to,
            remainder: Fr::ZERO,
            index: 0,
        }
    }

    /// Records what an exit leaves and returns the remainder root.
    fn leave(&mut self, notes: &[Option<Note>]) -> Fr {
        let hash = |n: &Option<Note>| n.as_ref().map_or(Fr::ZERO, |n| n.record(self.ctx).hash());
        let commitments: Vec<_> = notes.iter().map(hash).collect();
        if commitments.iter().all(|c| *c == Fr::ZERO) {
            return Fr::ZERO;
        }
        let out = root(&commitments, self.batch_depth());
        self.batches.push(Batch {
            exit: true,
            commitments,
            notes: notes.to_vec(),
        });
        out
    }

    /// Source 1: the whole account, after a freeze.
    pub fn exit_account(&mut self, m: &Member, amount: u64, clock: u64, to: Fr) -> Result<Left> {
        let left = self.book.exit_account(m.index, amount)?;
        let marker = mark_account(m.nk, self.sequence).hash();
        self.markers.insert(marker);
        let note = (left > 0).then(|| Note::Balance {
            b: m.b(),
            amount: left,
            salt: remainder_salt(m.nk, marker).hash(),
        });
        let mut public = self.exit(1, clock, &[marker], amount, to);
        public.ledger = self.ledger();
        public.sequence = self.sequence;
        public.remainder = self.leave(std::slice::from_ref(&note));
        Ok(self.signed(m, public, vec![note]))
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
        let mut rights = vec![];
        let mut markers = vec![];
        for position in positions {
            let note = self.note(*position).ok_or("note")?;
            let marker = mark(m.nk, note.record(self.ctx).hash()).hash();
            rights.push(match note {
                _ if note.b() != m.b() => return Err("note"),
                Note::Grant(g) => Right::Grant(g.clone()),
                Note::Balance { amount, .. } => Right::Balance(*amount),
                Note::Ticket { .. } => return Err("a ticket is collected"),
            });
            if self.markers.contains(&marker) || markers.contains(&marker) {
                return Err("spent");
            }
            markers.push(marker);
        }
        let left = self
            .book
            .exit_notes(&rights, amount, clock / self.clock.day)?;
        self.markers.extend(&markers);
        let notes: Vec<_> = left
            .into_iter()
            .zip(&markers)
            .map(|(right, marker)| {
                let salt = remainder_salt(m.nk, *marker).hash();
                match right {
                    Right::Grant(g) if g.granted() > g.paid.into() => {
                        Some(Note::Grant(Grant { salt, ..g }))
                    }
                    Right::Balance(amount) if amount > 0 => Some(Note::Balance {
                        b: m.b(),
                        amount,
                        salt,
                    }),
                    _ => None,
                }
            })
            .collect();
        let mut public = self.exit(2, clock, &markers, amount, to);
        public.notes = self.note_root();
        public.remainder = self.leave(&notes);
        Ok(self.signed(m, public, notes))
    }

    /// Source 3: a request for the forced exit queue.
    pub fn exit_request(&self, m: &Member, clock: u64, to: Fr) -> Left {
        let mut public = self.exit(3, clock, &[], 0, to);
        public.index = m.index as u64 + 1;
        self.signed(m, public, vec![])
    }

    /// Pays a ticket. Returns the statement and the amount.
    pub fn collect(&mut self, m: &Member, position: u64) -> Result<(Record, u64)> {
        let note = self.note(position).ok_or("note")?.clone();
        let marker = mark(m.nk, note.record(self.ctx).hash()).hash();
        match note {
            Note::Ticket {
                b,
                amount,
                destination,
                ..
            } if b == m.b() => {
                if !self.markers.insert(marker) {
                    return Err("spent");
                }
                let root = self.note_root();
                Ok((collect(self.ctx, root, marker, amount, destination), amount))
            }
            _ => Err("ticket"),
        }
    }
}

/// Records are encrypted in whole blocks of three words.
fn pad(mut words: Vec<Fr>) -> Vec<Fr> {
    words.resize(words.len().next_multiple_of(3), Fr::ZERO);
    words
}

/// An address-sized value.
pub fn small_part(x: Fr) -> BigUint {
    crate::field::big(x) >> 8
}

fn key_root(keys: &[Option<KeyLeaf>]) -> Fr {
    root(&key_leaves(keys), depth(keys.len()))
}

pub fn key_leaves(keys: &[Option<KeyLeaf>]) -> Vec<Fr> {
    keys.iter()
        .map(|k| k.map_or(Fr::ZERO, |k| k.record().hash()))
        .collect()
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
