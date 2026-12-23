//! What one member has, rebuilt from the backup, the chain and an archive
//! folder. Nobody's service is needed for this.
use crate::archive::Archive;
use crate::catalog::Catalogs;
use crate::chain::{Chain, Happened};
use crate::member::Backup;
use crate::protocol::{Event, Mode, Profile, Status, Taken, EXIT, RETURNED, WAITING};
use anyhow::{ensure, Context, Error, Result};
use std::collections::BTreeMap;
use vault_model::encoding::{depth, mark_account, record_key, remainder_salt, salt, Grant};
use vault_model::field::{fr, Fr};
use vault_model::jubjub::Point;
use vault_model::leaving::{Batch, Holding, Public};
use vault_model::record::{self, Daily};
use vault_model::rules::{owned, take, Account, Right, CLAIM, WITHDRAW};
use vault_model::vault::{Bulletin, Member, Note, Seal};

/// A right in the note tree.
#[derive(Clone, Debug)]
pub struct Own {
    pub position: u64,
    pub note: Note,
    /// Paid out, or replaced by a later note.
    pub spent: bool,
}

#[derive(Clone, Debug)]
pub struct Paid {
    pub number: u64,
    pub day: u64,
    pub amount: u64,
    /// No close credited it, so it can go back to its payer.
    pub returned: bool,
}

pub struct Wallet {
    pub chain: Chain,
    pub backup: Backup,
    pub archive: Archive,
    pub profile: Profile,
    pub status: Status,
    pub now: u64,
    pub public: Public,
    pub catalogs: Catalogs,
    /// The current keys, once enrolled.
    pub member: Option<Member>,
    /// The account of the last close, unless it was paid out after a freeze.
    pub holding: Option<Holding>,
    pub notes: Vec<Own>,
    /// The record of every day, newest last.
    pub days: Vec<(u64, Daily)>,
    /// Deposits made by this account that no close has handled.
    pub deposits: Vec<Paid>,
    /// Day of each decision, and whether it is a correction.
    decisions: BTreeMap<u64, (u64, bool)>,
    settled: u64,
    key: Option<Fr>,
}

impl Wallet {
    pub fn open(backup: &Backup, archive: &Archive) -> Result<Self> {
        let chain = backup.place.chain()?;
        let (profile, status, now) = (chain.profile()?, chain.status()?, chain.now()?);
        let settings = profile.settings.clone();
        let first = chain.first_day(settings.get("clock.day"))?;
        let (address, asset) = (
            crate::felts::fr(chain.vault),
            crate::felts::fr(profile.token),
        );
        let public = Public::new(settings, chain.id(), address, asset);
        ensure!(public.ctx == profile.ctx, "the vault has another context");
        let mut wallet = Self {
            catalogs: Catalogs::new(public.shape, first),
            backup: backup.clone(),
            archive: archive.clone(),
            chain,
            profile,
            status,
            now,
            public,
            member: None,
            holding: None,
            notes: vec![],
            days: vec![],
            deposits: vec![],
            decisions: BTreeMap::new(),
            settled: 0,
            key: None,
        };
        let history = wallet.chain.history()?;
        for (i, happened) in history.iter().enumerate() {
            wallet.apply(happened, history.get(i + 1))?;
        }
        wallet.look_up_markers()?;
        Ok(wallet)
    }
    pub fn member(&self) -> Result<&Member> {
        self.member.as_ref().context("this member is not enrolled")
    }
    pub fn frozen(&self) -> bool {
        self.status.mode == Mode::Frozen
    }
    /// Days that have ended, as an exit counts them.
    pub fn ended(&self) -> u64 {
        self.now / self.profile.settings.get("clock.day")
    }

    fn apply(&mut self, happened: &Happened, next: Option<&Happened>) -> Result<()> {
        match &happened.event {
            Event::Keys(leaf) => {
                self.public.keys[leaf.index as usize] = Some(*leaf);
                if leaf.b == self.backup.b() {
                    let member = self.backup.member(leaf.index as usize, leaf.epoch);
                    ensure!(
                        member.leaf() == *leaf,
                        "the backup does not match these keys"
                    );
                    self.member = Some(member);
                }
            }
            Event::Catalog { day, entries } => self.catalogs.publish(*day, entries)?,
            Event::Decision {
                number,
                day,
                correction,
                ..
            } => {
                let decision = (*day, correction.is_some());
                self.decisions.insert(*number, decision);
            }
            Event::Deposited {
                number,
                payer,
                day,
                amount,
                ..
            } if *payer == crate::felts::fr(self.backup.account.address) => {
                let (number, day, amount) = (*number, *day, *amount);
                self.deposits.push(Paid {
                    number,
                    day,
                    amount,
                    returned: false,
                });
            }
            // The event that follows says which bulletin or exit it belongs to.
            Event::Leaf {
                leaf, commitments, ..
            } => {
                let next = next
                    .filter(|n| n.tx == happened.tx)
                    .context("a leaf alone")?;
                let batch = match &next.event {
                    Event::Closed {
                        sequence,
                        day,
                        kind,
                        close,
                        ..
                    } => {
                        let found = self.archive.bulletin(close.bulletin)?;
                        self.public.sequence = *sequence;
                        self.closed(*day, *kind, close.decisions, &found)?
                    }
                    Event::Awarded {
                        number, bulletin, ..
                    } => {
                        let found = self.archive.bulletin(*bulletin)?;
                        self.awarded(*number, &found)?
                    }
                    Event::Paid { kind: EXIT, .. } => self.left(happened, commitments)?,
                    _ => anyhow::bail!("a leaf of an unknown kind"),
                };
                ensure!(batch.leaf == *leaf, "the archive does not match the chain");
                self.public.batches.push(batch);
            }
            _ => {}
        }
        Ok(())
    }

    /// The record key after a close, which renews it for the positions whose
    /// keys it processed.
    fn renew(
        &mut self,
        me: &Member,
        cipher: &[Fr],
        points: &[Option<Point>],
        open: impl Fn(Fr) -> bool,
    ) -> Result<Fr> {
        if let Some(key) = self.key.filter(|k| open(*k)) {
            return Ok(key);
        }
        ensure!(!cipher.is_empty(), "empty record");
        let epochs = (1..=me.epoch).rev();
        let views: Vec<_> = epochs
            .map(|e| self.backup.member(me.index, e).view)
            .collect();
        let mut keys = points
            .iter()
            .flatten()
            .flat_map(|k| views.iter().map(|v| record_key(k.times(v)).hash()));
        let key = keys
            .find(|k| open(*k))
            .context("the member's record does not open")?;
        self.key = Some(key);
        Ok(key)
    }

    fn closed(&mut self, day: u64, kind: u64, decisions: u64, b: &Bulletin) -> Result<Batch> {
        let (shape, sequence) = (self.public.shape, self.public.sequence);
        (self.public.accounts, self.public.rest) = (b.accounts.clone(), b.rest);
        let mut notes = vec![None; shape.places()];
        let settled: Vec<_> = (self.settled..self.settled + decisions).collect();
        self.settled += decisions;
        let me = self.member.clone();
        let record = me.as_ref().and_then(|m| b.records.get(m.index)?.as_ref());
        if let (Some(me), Some(cipher)) = (me, record) {
            let read = |key: Fr| record::open(&shape, cipher, [key, b.attempt], sequence, kind);
            let key = self.renew(&me, cipher, &b.points, |k| read(k).is_ok())?;
            let daily = read(key).map_err(Error::msg)?;
            let seal = |place: usize| salt(key, b.attempt, place as u64).hash();
            let catalog = self.catalogs.of(day)?;
            let own = (1 + shape.decisions) * me.index;
            let ctx = self.public.ctx;
            let mut add = |place: usize, note: Note| {
                // Another member's commitment, or an unused place, is not ours.
                if b.notes[place] == note.record(ctx).hash() {
                    notes[place] = Some(note);
                }
            };
            let fees = Grant::new(&catalog, day, 0, daily.fees.clone(), 0, shape.no_round);
            add(own, granted(fees, me.b(), seal(own)));
            for (r, (number, (shares, rest))) in settled.iter().zip(&daily.awards).enumerate() {
                let place = own + 1 + r;
                let grant = self.reward(*number, &me, shares, *rest)?;
                add(place, granted(grant, me.b(), seal(place)));
            }
            let slots = (1 + shape.decisions) * shape.members;
            let ticket = |place: usize, amount: u64, destination: Fr| Note::Ticket {
                b: me.b(),
                amount,
                destination,
                sequence,
                slot: place as u64,
                salt: seal(place),
            };
            for (s, done) in daily.orders.iter().enumerate() {
                let place = slots + 2 * s;
                match done.as_ref().filter(|d| d.reason == 0) {
                    Some(d) if d.action == CLAIM => {
                        let from = self
                            .notes
                            .iter()
                            .find(|n| n.note.record(ctx).hash() == d.other);
                        if let Some(Note::Grant(g)) = from.map(|n| &n.note) {
                            let grant = Grant {
                                paid: g.paid + d.amount,
                                ..g.clone()
                            };
                            add(place, granted(grant, me.b(), seal(place)));
                        }
                    }
                    Some(d) if d.action == WITHDRAW => {
                        add(place + 1, ticket(place + 1, d.amount, d.other));
                    }
                    _ => {}
                }
            }
            if let Some((amount, destination)) = daily.forced {
                for f in 0..shape.forced {
                    let place = slots + 2 * shape.slots + f;
                    add(place, ticket(place, amount, destination));
                }
            }
            self.holding = Some(Holding {
                account: Account {
                    cash: daily.cash,
                    lp: daily.lp.clone(),
                },
                seal: Seal {
                    b: me.b(),
                    key,
                    salt: seal(shape.places() + me.index),
                },
            });
            let holding = self.holding.as_ref().expect("just read");
            let leaf = holding.leaf(me.index);
            ensure!(
                b.accounts[me.index] == leaf,
                "the record does not match the account"
            );
            self.days.push((day, daily));
        }
        self.keep(false, b.notes.clone(), notes)
    }

    fn reward(&mut self, number: u64, me: &Member, shares: &[u64], own: u64) -> Result<Grant> {
        let (day, _) = *self.decisions.get(&number).context("unknown decision")?;
        let catalog = self.catalogs.of(day)?;
        let days = owned(&catalog, me.index);
        let days = days.map_or(self.public.shape.no_round, |n| catalog[n].duration);
        Ok(Grant::new(
            &catalog,
            day,
            number + 1,
            shares.to_vec(),
            own,
            days,
        ))
    }

    fn awarded(&mut self, number: u64, b: &Bulletin) -> Result<Batch> {
        let shape = self.public.shape;
        let mut notes = vec![None; shape.places()];
        let me = self.member.clone();
        let record = me.as_ref().and_then(|m| b.records.get(m.index)?.as_ref());
        if let (Some(me), Some(cipher), Some(key)) = (me, record, self.key) {
            let (_, correction) = *self.decisions.get(&number).context("unknown decision")?;
            let kind = 7 + u64::from(correction);
            let daily = record::open(&shape, cipher, [key, b.attempt], number, kind);
            let daily = daily.map_err(Error::msg).context("late award")?;
            let place = (1 + shape.decisions) * me.index + 1;
            let (shares, own) = &daily.awards[0];
            let grant = self.reward(number, &me, shares, *own)?;
            let note = granted(grant, me.b(), salt(key, b.attempt, place as u64).hash());
            if b.notes[place] == note.record(self.public.ctx).hash() {
                notes[place] = Some(note);
            }
        }
        self.keep(false, b.notes.clone(), notes)
    }

    /// What an exit left. If it was this member's, the notes follow from its
    /// public amount, its clock and the order of its markers.
    fn left(&mut self, happened: &Happened, commitments: &[Fr]) -> Result<Batch> {
        let mut notes = vec![None; commitments.len()];
        if self.member.is_some() {
            for mut call in self.chain.arguments(happened.tx, "exit")? {
                let kept = self.rebuild(&Taken::read(&mut call)?);
                let hash = |n: &Option<Note>| {
                    let record = n.as_ref().map(|n| n.record(self.public.ctx).hash());
                    record.unwrap_or_default()
                };
                if let Some(kept) =
                    kept.filter(|k| k.iter().map(hash).eq(commitments.iter().copied()))
                {
                    notes = kept;
                }
            }
        }
        self.keep(true, commitments.to_vec(), notes)
    }
    fn rebuild(&self, taken: &Taken) -> Option<Vec<Option<Note>>> {
        let me = self.member.as_ref()?;
        let used = taken.markers.iter().filter(|m| **m != fr(0u64));
        let (ctx, places) = (self.public.ctx, self.public.shape.exit_notes);
        let b = me.b();
        let mut kept: Vec<_> = if taken.markers[0] == self.account_marker()? {
            let left = self.holding.as_ref()?.account.all() - u128::from(taken.amount);
            let salt = remainder_salt(me.nk, taken.markers[0]).hash();
            vec![balance(b, left as u64, salt)]
        } else {
            let rights = used.clone().map(|marker| {
                let mut own = self.notes.iter();
                own.find(|n| n.note.marker(me, ctx) == *marker)?
                    .note
                    .right()
                    .ok()
            });
            let rights: Vec<_> = rights.collect::<Option<_>>()?;
            let ended = taken.clock / self.profile.settings.get("clock.day");
            let left = take(&rights, taken.amount, ended, places).ok()?;
            let kept = left
                .into_iter()
                .zip(used)
                .map(|(right, marker)| right.kept(b, remainder_salt(me.nk, *marker).hash()));
            kept.collect()
        };
        kept.resize(places, None);
        Some(kept)
    }

    fn keep(
        &mut self,
        exit: bool,
        commitments: Vec<Fr>,
        notes: Vec<Option<Note>>,
    ) -> Result<Batch> {
        let batch = self.public.batches.len();
        for (place, note) in notes.iter().enumerate() {
            let worth = note.as_ref().is_some_and(|n| n.worth() > 0);
            if let Some(note) = note.clone().filter(|_| worth) {
                self.notes.push(Own {
                    position: self.public.position(batch, place),
                    note,
                    spent: false,
                });
            }
        }
        let levels = depth(self.public.shape.places());
        Ok(Batch::new(exit, commitments, notes, levels))
    }

    fn account_marker(&self) -> Option<Fr> {
        Some(mark_account(self.member.as_ref()?.nk, self.public.sequence).hash())
    }
    fn look_up_markers(&mut self) -> Result<()> {
        let Some(me) = self.member.clone() else {
            return Ok(());
        };
        for own in &mut self.notes {
            own.spent = self.chain.is_spent(own.note.marker(&me, self.public.ctx))?;
        }
        if self.frozen()
            && self
                .chain
                .is_spent(self.account_marker().expect("enrolled"))?
        {
            self.holding = None;
        }
        let mut open = vec![];
        for mut paid in std::mem::take(&mut self.deposits) {
            let state = self.chain.deposit_state(paid.number)?;
            paid.returned = state == RETURNED;
            if paid.returned || state == WAITING {
                open.push(paid);
            }
        }
        self.deposits = open;
        Ok(())
    }
}

fn granted(grant: Grant, b: Fr, salt: Fr) -> Note {
    Note::Grant(Grant { b, salt, ..grant })
}

fn balance(b: Fr, amount: u64, salt: Fr) -> Option<Note> {
    Right::Balance(amount).kept(b, salt)
}
