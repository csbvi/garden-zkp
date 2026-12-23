//! What a member proves alone. It needs the member's secrets, the chain and the
//! archive, and nothing that only the operators hold.
use crate::encoding::*;
use crate::field::{ascii, big, fr, Fr, Result};
use crate::jubjub::{self, Point, Signature};
use crate::poseidon::pair;
use crate::rules::{take, Account, Right, Shape};
use crate::text::Text;
use crate::vault::{Member, Note, Seal};
use ark_ff::AdditiveGroup;
use serde_json::{json, Value};

/// One appended leaf of the note tree. The commitments of an exit are public,
/// and only its member can open them.
#[derive(Clone, Debug)]
pub struct Batch {
    pub exit: bool,
    pub leaf: Fr,
    pub commitments: Vec<Fr>,
    pub notes: Vec<Option<Note>>,
}

impl Batch {
    pub fn new(exit: bool, commitments: Vec<Fr>, notes: Vec<Option<Note>>, depth: usize) -> Self {
        let inner = root(&commitments, depth);
        let leaf = if exit {
            exit_batch(inner)
        } else {
            batch(inner)
        };
        Self {
            exit,
            leaf: leaf.hash(),
            commitments,
            notes,
        }
    }
}

/// Everything about one vault that is public.
#[derive(Clone, Debug)]
pub struct Public {
    pub settings: Settings,
    pub shape: Shape,
    pub chain: Fr,
    pub address: Fr,
    pub asset: Fr,
    pub rules: Fr,
    pub ctx: Fr,
    /// Closes so far.
    pub sequence: u64,
    /// Account leaves and `rest` of the last close.
    pub accounts: Vec<Fr>,
    pub rest: Fr,
    pub keys: Vec<Option<KeyLeaf>>,
    pub batches: Vec<Batch>,
}

/// A member's account in the last close.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub account: Account,
    pub seal: Seal,
}

impl Holding {
    pub fn leaf(&self, index: usize) -> Fr {
        let (a, s) = (&self.account, &self.seal);
        account(index as u64, s.b, s.key, a.cash, &a.lp, s.salt).hash()
    }
}

/// An exit or a forced exit request.
#[derive(Clone, Debug)]
pub struct Left {
    pub public: Exit,
    pub signature: Signature,
    pub statement: Record,
    /// What stays, by right.
    pub remainder: Vec<Option<Note>>,
    pub witness: Value,
}

#[derive(Clone, Debug)]
pub struct Collected {
    pub notes: Fr,
    pub marker: Fr,
    pub amount: u64,
    pub destination: Fr,
    pub statement: Record,
    pub witness: Value,
}

pub(crate) fn resized<T: Clone + Default>(xs: &[T], n: usize) -> Vec<T> {
    let mut xs = xs.to_vec();
    xs.resize(n, T::default());
    xs
}

impl Public {
    pub fn new(settings: Settings, chain: Fr, address: Fr, asset: Fr) -> Self {
        let shape = Shape::from(&settings);
        let rules = settings.record().hash();
        Self {
            rules,
            ctx: context(chain, address, asset, rules).hash(),
            shape,
            settings,
            chain,
            address,
            asset,
            sequence: 0,
            accounts: vec![Fr::ZERO; shape.members],
            rest: rest(0, 0, Fr::ZERO).hash(),
            keys: vec![None; shape.members],
            batches: vec![],
        }
    }
    pub fn batch_depth(&self) -> usize {
        depth(self.shape.places())
    }
    pub fn ledger(&self) -> Fr {
        ledger(root(&self.accounts, depth(self.shape.members)), self.rest).hash()
    }
    pub fn key_root(&self) -> Fr {
        root(&key_leaves(&self.keys), depth(self.shape.members))
    }
    pub fn note_root(&self) -> Fr {
        root(&self.leaves(), self.shape.note_depth)
    }
    fn leaves(&self) -> Vec<Fr> {
        self.batches.iter().map(|b| b.leaf).collect()
    }
    pub fn position(&self, batch: usize, place: usize) -> u64 {
        ((batch as u64) << self.batch_depth()) + place as u64
    }
    /// Batch and place of a position.
    pub fn split(&self, position: u64) -> (usize, usize) {
        let depth = self.batch_depth();
        (
            (position >> depth) as usize,
            (position & ((1 << depth) - 1)) as usize,
        )
    }

    /// Paths of a note, which must be where the member says it is.
    fn paths(&self, position: u64, commitment: Fr) -> Result<(bool, [Vec<Fr>; 2])> {
        let (leaf, place) = self.split(position);
        let batch = self.batches.get(leaf).ok_or("note position")?;
        if batch.commitments.get(place) != Some(&commitment) {
            return Err("the note is not at that position");
        }
        let inner = path(&batch.commitments, self.batch_depth(), place);
        let outer = path(&self.leaves(), self.shape.note_depth, leaf);
        Ok((batch.exit, [inner, outer]))
    }

    /// Source 1: the whole account, after a freeze.
    pub fn exit_account(
        &self,
        m: &Member,
        holding: &Holding,
        amount: u64,
        clock: u64,
        to: Fr,
    ) -> Result<Left> {
        let left = holding.account.all();
        let left = u64::try_from(left).map_err(|_| "amount above 64 bits")?;
        let left = left.checked_sub(amount).ok_or("amount")?;
        let marker = mark_account(m.nk, self.sequence).hash();
        let note = Right::Balance(left).kept(m.b(), remainder_salt(m.nk, marker).hash());
        let mut public = self.exit(1, clock, &[marker], amount, to);
        public.ledger = self.ledger();
        public.sequence = self.sequence;
        self.leave(m, public, vec![note], Some(holding), &[])
    }

    /// Source 2: up to `exit_notes` grant or balance notes with their positions.
    pub fn exit_notes(
        &self,
        m: &Member,
        rights: &[(u64, Note)],
        amount: u64,
        clock: u64,
        to: Fr,
    ) -> Result<Left> {
        let held: Vec<_> = rights.iter().map(|r| r.1.right()).collect::<Result<_>>()?;
        let ended = clock / self.settings.get("clock.day");
        let left = take(&held, amount, ended, self.shape.exit_notes)?;
        let markers: Vec<_> = rights.iter().map(|r| r.1.marker(m, self.ctx)).collect();
        let kept = left
            .into_iter()
            .zip(&markers)
            .map(|(right, marker)| right.kept(m.b(), remainder_salt(m.nk, *marker).hash()));
        let mut public = self.exit(2, clock, &markers, amount, to);
        public.notes = self.note_root();
        self.leave(m, public, kept.collect(), None, rights)
    }

    /// Source 3: a request for the forced exit queue.
    pub fn exit_request(&self, m: &Member, clock: u64, to: Fr) -> Result<Left> {
        let mut public = self.exit(3, clock, &[], 0, to);
        public.index = m.index as u64 + 1;
        self.leave(m, public, vec![], None, &[])
    }

    fn exit(&self, source: u64, clock: u64, markers: &[Fr], amount: u64, to: Fr) -> Exit {
        Exit {
            source,
            ledger: Fr::ZERO,
            sequence: 0,
            notes: Fr::ZERO,
            keys: self.key_root(),
            clock,
            markers: resized(markers, self.shape.exit_notes),
            amount,
            destination: to,
            remainder: Fr::ZERO,
            commitments: vec![Fr::ZERO; self.shape.exit_notes],
            index: 0,
        }
    }

    /// The batch that an exit appends, if any. Only its member has the notes.
    pub fn remainder(&self, commitments: &[Fr], notes: &[Option<Note>]) -> Option<Batch> {
        let kept = commitments.iter().any(|c| *c != Fr::ZERO);
        let batch = || {
            Batch::new(
                true,
                commitments.to_vec(),
                notes.to_vec(),
                self.batch_depth(),
            )
        };
        kept.then(batch)
    }

    fn leave(
        &self,
        m: &Member,
        mut public: Exit,
        remainder: Vec<Option<Note>>,
        holding: Option<&Holding>,
        rights: &[(u64, Note)],
    ) -> Result<Left> {
        for (commitment, note) in public.commitments.iter_mut().zip(&remainder) {
            *commitment = note
                .as_ref()
                .map_or(Fr::ZERO, |n| n.record(self.ctx).hash());
        }
        if let Some(batch) = self.remainder(&public.commitments, &remainder) {
            public.remainder = root(&batch.commitments, self.batch_depth());
        }
        let signature = jubjub::sign(&m.spend, public.message(self.ctx).hash());
        let statement = public.statement(self.ctx);
        let witness = self.exit_witness(m, &public, signature, &statement, holding, rights)?;
        Ok(Left {
            signature,
            statement,
            public,
            remainder,
            witness,
        })
    }

    /// The input of the `exit` circuit.
    fn exit_witness(
        &self,
        m: &Member,
        public: &Exit,
        signature: Signature,
        statement: &Record,
        holding: Option<&Holding>,
        rights: &[(u64, Note)],
    ) -> Result<Value> {
        let (shape, members) = (self.shape, depth(self.shape.members));
        // The digest of the settings before the day length.
        let settings = self.settings.record().values();
        let at = Settings::place("clock.day");
        let seed = pair(ascii("RULES"), fr(settings.len() as u64));
        let earlier = settings[..at].iter().fold(seed, |h, x| pair(h, *x));
        let key = m.leaf();
        let account = holding.map_or(Account::empty(shape.nodes), |h| h.account.clone());
        let seal = holding.map_or(Seal::default(), |h| h.seal);

        let empty = Grant {
            b: Fr::ZERO,
            day: 0,
            settlement: 0,
            paid: 0,
            salt: Fr::ZERO,
            durations: vec![0; shape.nodes + 1],
            amounts: vec![0; shape.nodes + 1],
        };
        let mut places = vec![];
        for e in 0..shape.exit_notes {
            let mut place = json!({"used": "0", "balance": "0", "position": "0", "exit": "0",
                "inner": vec![Fr::ZERO; self.batch_depth()].write(),
                "outer": vec![Fr::ZERO; shape.note_depth].write()});
            let mut grant = empty.clone();
            if let Some((position, note)) = rights.get(e) {
                let (exit, [inner, outer]) = self.paths(*position, note.record(self.ctx).hash())?;
                place = json!({"used": "1", "balance": "0", "position": position.to_string(),
                    "exit": u8::from(exit).to_string(), "inner": inner.write(), "outer": outer.write()});
                match note {
                    Note::Grant(g) => grant = g.clone(),
                    Note::Balance { amount, salt, .. } => {
                        place["balance"] = "1".into();
                        (grant.salt, grant.amounts[0]) = (*salt, *amount);
                    }
                    Note::Ticket { .. } => return Err("a ticket is collected"),
                }
            }
            place["day"] = grant.day.to_string().into();
            place["settlement"] = grant.settlement.to_string().into();
            place["paid"] = grant.paid.to_string().into();
            place["salt"] = grant.salt.write();
            place["durations"] = texts(&grant.durations);
            place["amounts"] = texts(&grant.amounts);
            places.push(place);
        }
        let mut out = json!({
            "statement": statement.hash().write(),
            "chain": self.chain.write(), "vault": self.address.write(), "asset": self.asset.write(),
            "earlier": earlier.write(), "length": settings[at].write(),
            "settings": settings[at + 1..].to_vec().write(),
            "source": public.source.to_string(), "ledgerRoot": public.ledger.write(),
            "sequence": public.sequence.to_string(), "noteRoot": public.notes.write(),
            "keyRoot": public.keys.write(), "clock": public.clock.to_string(),
            "amount": public.amount.to_string(), "destination": public.destination.write(),
            "secret": m.nk.write(), "index": m.index.to_string(), "epoch": m.epoch.to_string(),
            "keys": vec![key.spend.0, key.spend.1, key.view.0, key.view.1].write(),
            "recovery": key.recovery.write(),
            "keySiblings": path(&key_leaves(&self.keys), members, m.index).write(),
            "signature": vec![signature.r.0, signature.r.1, signature.s].write(),
            "key": seal.key.write(), "cash": account.cash.to_string(), "lp": texts(&account.lp),
            "accountSalt": seal.salt.write(),
            "accountSiblings": path(&self.accounts, members, m.index).write(),
            "rest": self.rest.write(),
        });
        for name in [
            "used",
            "balance",
            "day",
            "settlement",
            "paid",
            "salt",
            "durations",
            "amounts",
            "position",
            "exit",
            "inner",
            "outer",
        ] {
            out[name] = places.iter().map(|p| p[name].clone()).collect();
        }
        Ok(out)
    }

    /// Pays a ticket to the address it was issued for.
    pub fn collect(&self, m: &Member, position: u64, note: &Note) -> Result<Collected> {
        let Note::Ticket {
            amount,
            destination,
            sequence,
            slot,
            salt,
            ..
        } = note
        else {
            return Err("ticket");
        };
        let (_, [inner, outer]) = self.paths(position, note.record(self.ctx).hash())?;
        let (notes, marker) = (self.note_root(), note.marker(m, self.ctx));
        let statement = collect(self.ctx, notes, marker, *amount, *destination);
        let witness = json!({
            "statement": statement.hash().write(), "context": self.ctx.write(),
            "root": notes.write(), "secret": m.nk.write(), "amount": amount.to_string(),
            "destination": destination.write(), "sequence": sequence.to_string(),
            "place": slot.to_string(), "salt": salt.write(), "position": position.to_string(),
            "inner": inner.write(), "outer": outer.write(),
        });
        Ok(Collected {
            notes,
            marker,
            amount: *amount,
            destination: *destination,
            statement,
            witness,
        })
    }

    /// The input of the `challenge` circuit: every operator promised `leaf` for a
    /// slot, and `inbox` is what the locked slots hold.
    pub fn challenge_witness(
        &self,
        day: u64,
        inbox: &[Fr],
        (slot, leaf): (usize, Fr),
        promises: &[Signature],
        operators: [Point; 3],
    ) -> Value {
        let depth = depth(inbox.len());
        let root = root(inbox, depth);
        let statement = challenge(self.ctx, day, root, operators).hash();
        let signatures: Vec<_> = promises.iter().map(|s| vec![s.r.0, s.r.1, s.s]).collect();
        let keys: Vec<_> = operators.iter().map(|k| vec![k.0, k.1]).collect();
        json!({
            "statement": statement.write(), "context": self.ctx.write(), "day": day.to_string(),
            "inbox": root.write(), "keys": keys.write(), "slot": slot.to_string(),
            "promised": leaf.write(), "locked": inbox[slot].write(),
            "siblings": path(inbox, depth, slot).write(), "signatures": signatures.write(),
        })
    }
    /// The input of the `keys` circuit. `old` holds the keys being replaced.
    pub fn keys_witness(&self, index: usize, new: &Member, old: Option<&Member>) -> Value {
        let leaf = new.leaf();
        let before = old.map(Member::leaf);
        let hash = before.map_or(Fr::ZERO, |k| k.record().hash());
        let points = before.map_or(vec![Fr::ZERO; 4], |k| {
            vec![k.spend.0, k.spend.1, k.view.0, k.view.1]
        });
        let next = leaf.record().hash();
        json!({
            "statement": keys(self.ctx, index as u64, hash, next, leaf.b, leaf.epoch).hash().write(),
            "context": self.ctx.write(), "index": index.to_string(), "oldLeaf": hash.write(),
            "epoch": leaf.epoch.to_string(),
            "secrets": vec![new.spend.clone(), new.view.clone()].write(),
            "recovery": leaf.recovery.write(), "marker": new.nk.write(), "beneficiary": leaf.b.write(),
            "oldKeys": points.write(),
            "oldRecovery": old.map_or(Fr::ZERO, |o| o.recovery).write(),
        })
    }
}

fn texts(values: &[u64]) -> Value {
    values.iter().map(u64::to_string).collect()
}

impl Right {
    /// The note for what an exit left of this right, if anything.
    pub fn kept(self, b: Fr, salt: Fr) -> Option<Note> {
        let note = match self {
            Self::Grant(g) => Note::Grant(Grant { salt, ..g }),
            Self::Balance(amount) => Note::Balance { b, amount, salt },
        };
        (note.worth() > 0).then_some(note)
    }
}

impl Note {
    /// What the note can still pay, now or later.
    pub fn worth(&self) -> u64 {
        match self {
            // Every grant is part of a pot or a fee, so it fits.
            Self::Grant(g) => (g.granted() - u128::from(g.paid)) as u64,
            Self::Ticket { amount, .. } | Self::Balance { amount, .. } => *amount,
        }
    }
    /// The single-use marker that spends this note.
    pub fn marker(&self, m: &Member, ctx: Fr) -> Fr {
        mark(m.nk, self.record(ctx).hash()).hash()
    }
    pub fn right(&self) -> Result<Right> {
        match self {
            Self::Grant(g) => Ok(Right::Grant(g.clone())),
            Self::Balance { amount, .. } => Ok(Right::Balance(*amount)),
            Self::Ticket { .. } => Err("a ticket is collected"),
        }
    }
}

/// An address-sized value.
pub fn small_part(x: Fr) -> num_bigint::BigUint {
    big(x) >> 8
}

pub fn key_leaves(keys: &[Option<KeyLeaf>]) -> Vec<Fr> {
    keys.iter()
        .map(|k| k.map_or(Fr::ZERO, |k| k.record().hash()))
        .collect()
}
