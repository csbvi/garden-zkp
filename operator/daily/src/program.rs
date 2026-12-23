//! The daily program. Each step looks at the chain and the journal and does the
//! one thing that is due, so it can stop anywhere and start again.
use crate::journal::Journal;
use crate::network::{promise_key, Network};
use crate::office::{Office, Scores, Terms};
use crate::state::{award, close, inputs_file, scores_file, Inputs, State};
use anyhow::{ensure, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use starknet_rust::core::types::{Call, Felt};
use std::path::{Path, PathBuf};
use vault_kit::archive::{keep, keep_slots};
use vault_kit::chain::{call, Chain, Gas, Key, Refused};
use vault_kit::felts::{Args, Reader};
use vault_kit::intake::{Desk, Reply, Request};
use vault_kit::protocol::{keys_args, Close, Mode};
use vault_kit::prover::Prover;
use vault_model::encoding::{credit, promise, KeyLeaf};
use vault_model::field::{fr, Fr};
use vault_model::jubjub;
use vault_model::rules::{Decision, CLAIM};
use vault_model::text;
use vault_model::vault::{Bulletin, Deposit, Note, Placed, Posted, Today};

const SEAL: u64 = 1;
const MISSED: u64 = 2;
/// Replicas that have to attest. All of them store.
const QUORUM: usize = 2;

pub struct Program {
    pub network: Network,
    pub chain: Chain,
    pub journal: Journal,
    pub desk: Desk,
    pub office: Office,
    /// One folder for each replica.
    pub replicas: Vec<PathBuf>,
    pub prover: Prover,
    pub state: State,
}

/// Something the program did.
#[derive(Clone, Debug)]
pub struct Did {
    pub what: String,
    pub gas: Option<Gas>,
    /// Time of a proof.
    pub seconds: Option<f64>,
}

impl std::fmt::Display for Did {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:<44}", self.what)?;
        match self.gas {
            Some(gas) => write!(f, "{:>13} gas", gas.l2)?,
            None => write!(f, "{:17}", "")?,
        }
        match self.seconds {
            Some(seconds) => write!(f, "{seconds:>7.1} s proof"),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Next {
    Did(Did),
    /// Nothing is due before this time, unless a member or the office asks.
    Wait(u64),
}

/// The most words of calldata in one transaction.
const MOST_WORDS: usize = 5_000;

/// An order in its slot.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Taken {
    request: String,
    placed: Placed,
}

#[derive(Serialize, Deserialize)]
struct Opening {
    member: usize,
    #[serde(with = "text")]
    salt: Fr,
}

/// What a close and a late award have in common once they are computed.
struct Computed {
    name: String,
    circuit: &'static str,
    bulletin: Bulletin,
    statement: Fr,
    witness: Value,
}

fn did(what: impl Into<String>) -> Option<Did> {
    Some(Did {
        what: what.into(),
        gas: None,
        seconds: None,
    })
}

fn refuse<T>(reason: &str) -> Result<T> {
    Err(Refused(reason.into()).into())
}

impl Program {
    /// `folder` holds the network's description and everything the program keeps.
    pub fn open(folder: &Path) -> Result<Self> {
        let network = Network::open(folder)?;
        let chain = network.place.chain()?;
        let replicas = (0..network.replicas.len()).map(|r| folder.join(format!("replica-{r}")));
        Ok(Self {
            state: State::new(&chain)?,
            journal: Journal::open(&folder.join("journal"))?,
            desk: Desk(folder.join("intake")),
            office: Office(folder.join("office")),
            replicas: replicas.collect(),
            prover: Prover::new(network.built.clone(), &chain.profile()?.settings),
            network,
            chain,
        })
    }

    pub fn step(&mut self) -> Result<Next> {
        self.state.refresh(&self.chain, &self.journal)?;
        let done = match self.state.status.mode {
            Mode::Frozen => self.frozen()?,
            Mode::FreezeDue => {
                self.send("freeze", &self.network.operators[0], "freeze", Args::new())?
            }
            _ => self.running()?,
        };
        Ok(match done {
            Some(did) => Next::Did(did),
            None => Next::Wait(self.next_time()),
        })
    }

    fn running(&mut self) -> Result<Option<Did>> {
        let s = &self.state;
        let (day, clock) = (s.status.day, |name: &str| {
            s.setting(&format!("clock.{name}"))
        });
        let time = s.now.checked_sub(s.status.effective_at);
        let (lock, seal_end, length) = (clock("lock"), clock("seal_end"), clock("day"));
        let (lock_end, admission) = (clock("lock_end"), clock("admission_end"));
        let paused = s.status.mode == Mode::Paused;
        let admits = !paused && time.is_some_and(|t| t < admission);
        let locked = s.status.inbox != fr(0u64);

        if let Some(done) = self.requests(admits)? {
            return Ok(Some(done));
        }
        if let Some(done) = self.catalog()? {
            return Ok(Some(done));
        }
        if admits {
            if let Some(done) = self.funding(day)? {
                return Ok(Some(done));
            }
        }
        if let Some(done) = self.scores(admits)? {
            return Ok(Some(done));
        }
        let Some(time) = time else {
            return Ok(None);
        };
        if !paused && !locked && (lock..lock_end).contains(&time) {
            return self.lock(day);
        }
        if locked && !self.state.status.cancelled && (lock..seal_end).contains(&time) {
            return self.close(day, SEAL);
        }
        if time >= length {
            return self.close(day, MISSED);
        }
        Ok(None)
    }

    /// The next time at which something can become due.
    fn next_time(&self) -> u64 {
        let s = &self.state;
        let start = s.status.effective_at;
        let clock = |name: &str| start + s.setting(&format!("clock.{name}"));
        let mut times = vec![
            start,
            clock("lock"),
            clock("lock_end"),
            clock("challenge_end"),
            clock("seal_end"),
            clock("day"),
            s.status.deadline,
        ];
        if s.frozen() {
            times = vec![clock("day"), s.status.frozen_at + s.setting("clock.grace")];
        }
        let later = times.into_iter().filter(|t| *t > s.now);
        later.min().unwrap_or(u64::MAX)
    }

    /// One transaction, unless it has happened before.
    fn send(&self, name: &str, who: &Key, entry: &str, args: Args) -> Result<Option<Did>> {
        self.send_all(name, who, vec![call(self.chain.vault, entry, args)])
    }
    fn send_all(&self, name: &str, who: &Key, calls: Vec<Call>) -> Result<Option<Did>> {
        if self.journal.is_done(name)? {
            return Ok(None);
        }
        let receipt = self.journal.once(&self.chain, name, who, calls)?;
        Ok(Some(Did {
            what: name.into(),
            gas: Some(receipt.gas),
            seconds: None,
        }))
    }
    /// A payment into the vault, which it fetches itself.
    fn pay(&self, name: &str, amount: u64, entry: &str, args: Args) -> Result<Option<Did>> {
        let allow = Args::new().felt(self.chain.vault).felt(amount).felt(0u64);
        let calls = vec![
            call(self.network.token, "approve", allow),
            call(self.chain.vault, entry, args),
        ];
        self.send_all(name, &self.network.funder, calls)
    }

    // Intake.

    fn requests(&self, admits: bool) -> Result<Option<Did>> {
        for (id, request) in self.desk.waiting()? {
            let reply = match request {
                None => refuse("the request cannot be read"),
                // More words do not fit in a transaction.
                Some(Request::Enrol { proof, .. }) if proof.len() > MOST_WORDS => {
                    refuse("the proof is too long")
                }
                Some(Request::Enrol { keys, proof }) => {
                    if !admits {
                        continue;
                    }
                    match self.enrol(&id, &keys, &proof) {
                        Ok(None) => Ok(Reply::Done),
                        Ok(done) => return Ok(done),
                        Err(refused) => Err(refused),
                    }
                }
                Some(Request::Deposit { member, salt }) => self.opening(member, salt),
                Some(Request::Order(placed)) => self.order(&id, *placed),
            };
            let (what, reply) = match reply {
                Ok(reply) => ("answered", reply),
                Err(error) => match error.downcast_ref() {
                    Some(Refused(reason)) => ("refused", Reply::Refused(reason.clone())),
                    None => return Err(error),
                },
            };
            self.desk.settle(&id, &reply)?;
            self.journal.changed()?;
            return Ok(did(format!("{what} request {}", &id[..8])));
        }
        Ok(None)
    }
    fn enrol(&self, id: &str, keys: &KeyLeaf, proof: &[Felt]) -> Result<Option<Did>> {
        let args = keys_args(Args::new().wide(keys.b), keys).felts(proof);
        self.send(
            &format!("enrol-{}", &id[..16]),
            &self.network.catalog,
            "enrol",
            args,
        )
    }
    fn opening(&self, member: usize, salt: Fr) -> Result<Reply> {
        let keys = self.state.vault.keys.get(member).copied().flatten();
        let Some(keys) = keys else {
            return refuse("no such member");
        };
        let target = credit(keys.b, salt).hash();
        let opening = Opening { member, salt };
        self.journal
            .write(&format!("deposits/{target}"), &opening)?;
        Ok(Reply::Done)
    }

    fn slots(&self, day: u64) -> Result<Vec<Taken>> {
        let slots = self.journal.read(&format!("days/{day}/slots"))?;
        Ok(slots.unwrap_or_default())
    }
    /// Fixes the slot of an order and promises it.
    fn order(&self, id: &str, placed: Placed) -> Result<Reply> {
        let (s, day) = (&self.state, self.state.status.day);
        let mut slots = self.slots(day)?;
        let known = slots.iter().position(|t| t.request == id);
        let slot = match known {
            Some(slot) => slot,
            None => {
                if let Err(reason) = s.vault.admits(&placed) {
                    return refuse(reason);
                }
                if s.now >= s.lock_of(day) {
                    return refuse("the day is locked");
                }
                if slots.len() >= s.vault.shape.slots {
                    return refuse("every slot of the day is taken");
                }
                slots.push(Taken {
                    request: id.into(),
                    placed: placed.clone(),
                });
                self.journal.write(&format!("days/{day}/slots"), &slots)?;
                slots.len() - 1
            }
        };
        let (ctx, slot) = (s.vault.ctx, slot as u64);
        let leaf = placed.leaf(ctx, s.vault.shape.nodes);
        let message = promise(ctx, day, slot, leaf).hash();
        let operators = 0..self.network.operators.len();
        let promises = operators.map(|o| jubjub::sign(&promise_key(o), message));
        Ok(Reply::Slot {
            slot,
            leaf,
            promises: promises.collect(),
        })
    }

    // The office.

    /// Publishes tomorrow's terms as soon as the members they name are active.
    fn catalog(&mut self) -> Result<Option<Did>> {
        let s = &mut self.state;
        let today = s.now / s.setting("clock.day");
        let (day, shape) = (today + 1, s.vault.shape);
        let name = format!("catalog-{day}");
        let Some(terms) = self.office.catalog(day)?.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        let before = s.catalogs.of(today)?;
        let entries = terms.iter().map(|t: &Terms| t.entry(&shape, &before));
        let entries = entries.collect::<Result<Vec<_>>>()?;
        let accounts = &s.vault.book.accounts;
        let active = |p: u64| p == 0 || matches!(accounts.get(p as usize - 1), Some(Some(_)));
        if !entries.iter().all(|e| active(e.owner) && active(e.seeder)) {
            return Ok(None);
        }
        let args = Args::new()
            .felt(day)
            .list(&entries, vault_kit::protocol::entry_args);
        self.send(&name, &self.network.catalog, "publish_catalog", args)
    }
    fn funding(&self, day: u64) -> Result<Option<Did>> {
        let Some(amount) = self.office.funding(day)? else {
            return Ok(None);
        };
        let args = Args::new().felt(day).felt(amount);
        self.pay(&format!("funding-{day}"), amount, "fund_day", args)
    }

    /// Two operators confirm a decision, then the issuer posts it.
    fn scores(&self, admits: bool) -> Result<Option<Did>> {
        let s = &self.state;
        let open = s.decisions.values().filter(|d| !d.settled).count();
        for (name, scores) in self.office.scores()? {
            let last = match scores.correction {
                Some(_) => format!("correction-{name}"),
                None => format!("decision-{}", scores.day),
            };
            if self.journal.is_done(&last)? || !self.can_post(&scores, admits) {
                continue;
            }
            if !s.frozen() && open >= s.vault.shape.decisions {
                return Ok(None);
            }
            return self.post(&name, &last, &scores);
        }
        Ok(None)
    }
    fn can_post(&self, scores: &Scores, admits: bool) -> bool {
        let (s, day) = (&self.state, scores.day);
        let ended = s.now >= (day + 1) * s.setting("clock.day");
        let settled = |d: &crate::state::Waiting| {
            d.settled && d.posted.decision.day == day && d.posted.decision.correction.is_none()
        };
        match scores.correction {
            Some(_) => admits && !s.frozen() && s.decisions.values().any(settled),
            None if s.frozen() => {
                let cutoff = s.status.frozen_at + s.setting("clock.grace");
                ended && day <= s.status.day && s.now < cutoff
            }
            None => ended && day < s.status.day,
        }
    }
    fn post(&self, name: &str, last: &str, scores: &Scores) -> Result<Option<Did>> {
        let mut draw = self.journal.draw(&format!("scores-{name}"));
        let posted = Posted {
            decision: Decision {
                number: 0,
                day: scores.day,
                correction: scores.correction,
                points: scores.points.clone(),
            },
            basis: fr(0u64),
            salt: draw.field(),
        };
        ensure!(
            posted.decision.points.len() == self.state.vault.shape.members,
            "points"
        );
        let root = posted.root(self.state.vault.ctx);
        let file = scores_file(root);
        if self.journal.read::<Posted>(&file)?.is_none() {
            self.journal.write(&file, &posted)?;
        }
        let (kind, amount) = (u64::from(scores.correction.is_some()), scores.correction);
        let start = || Args::new().felt(scores.day);
        let whole = || start().felt(kind).felt(amount.unwrap_or(0)).wide(root);
        for (o, operator) in self.network.operators.iter().take(QUORUM).enumerate() {
            let done = self.send(
                &format!("confirm-{name}-{o}"),
                operator,
                "confirm_decision",
                whole(),
            )?;
            if done.is_some() {
                return Ok(done);
            }
        }
        let issuer = &self.network.issuer;
        let Some(amount) = amount else {
            return self.send(last, issuer, "post_decision", start().wide(root));
        };
        let args = || start().felt(amount).wide(root);
        let done = self.send(
            &format!("approve-{name}"),
            issuer,
            "approve_correction",
            args(),
        )?;
        match done {
            None => self.pay(last, amount, "fund_correction", args()),
            done => Ok(done),
        }
    }

    // The day.

    fn lock(&self, day: u64) -> Result<Option<Did>> {
        let slots: Vec<_> = self
            .slots(day)?
            .into_iter()
            .map(|t| Some(t.placed))
            .collect();
        let leaves = self.state.vault.inbox(day, &slots).map_err(Error::msg)?;
        let mut root = fr(0u64);
        for replica in &self.replicas {
            root = keep_slots(replica, day, &leaves)?;
        }
        for (r, replica) in self.network.replicas.iter().take(QUORUM).enumerate() {
            let args = Args::new().felt(day).wide(root);
            let done = self.send(
                &format!("attest-inbox-{day}-{r}"),
                replica,
                "attest_inbox",
                args,
            )?;
            if done.is_some() {
                return Ok(done);
            }
        }
        let args = Args::new().wide(root);
        self.send(&format!("lock-{day}"), &self.network.catalog, "lock", args)
    }

    /// The public inputs come from the vault, and the rest from the journal.
    /// Nothing that a close takes can change after the lock time.
    fn inputs(&mut self, day: u64, kind: u64) -> Result<Inputs> {
        let file = inputs_file(day, kind);
        if let Some(inputs) = self.journal.read(&file)? {
            return Ok(inputs);
        }
        let s = &mut self.state;
        let lock = s.lock_of(day);
        let ready = s.decisions.values().filter(|d| !d.settled && d.time < lock);
        let ready = ready.take(s.vault.shape.decisions);
        let decisions: Vec<_> = ready.map(|d| d.posted.clone()).collect();
        let args = Args::new().felt(kind).felt(decisions.len() as u64);
        let r = &mut self.chain.view("day_inputs", args)?;
        let _ = (r.number()?, r.number()?, r.fr()?, r.number()?);
        let _roots = [r.fr()?, r.fr()?, r.fr()?, r.fr()?];
        let funding = r.number()?;
        let deposits = r.many(|r: &mut Reader| {
            let (amount, target) = (r.number()?, r.fr()?);
            let opening: Option<Opening> = self.journal.read(&format!("deposits/{target}"))?;
            Ok(Deposit {
                amount,
                target,
                opening: opening.map(|o| (o.member, o.salt)),
            })
        })?;
        let _refresh = r.many(|r: &mut Reader| Ok((r.number()?, r.fr()?, r.point()?)))?;
        let forced = r.many(|r: &mut Reader| Ok((r.number()? as usize, r.address()?)))?;
        let slots = match kind {
            SEAL => self
                .slots(day)?
                .into_iter()
                .map(|t| Some(t.placed))
                .collect(),
            _ => vec![],
        };
        let s = &mut self.state;
        let today = Today {
            catalog: s.catalogs.of(day)?,
            funding,
            deposits,
            slots,
            forced,
            decisions,
            missed: kind == MISSED,
        };
        let spent = self.used_markers(&today)?;
        let inputs = Inputs { today, spent };
        self.journal.write(&file, &inputs)?;
        Ok(inputs)
    }
    fn used_markers(&self, today: &Today) -> Result<Vec<Fr>> {
        let mut out = vec![];
        for placed in today
            .slots
            .iter()
            .flatten()
            .filter(|p| p.order.action == fr(CLAIM))
        {
            if let Some(grant) = &placed.opening.grant {
                let note = Note::Grant(grant.clone())
                    .record(self.state.vault.ctx)
                    .hash();
                let marker = vault_model::encoding::mark(placed.opening.nk, note).hash();
                if self.chain.is_spent(marker)? {
                    out.push(marker);
                }
            }
        }
        Ok(out)
    }

    fn close(&mut self, day: u64, kind: u64) -> Result<Option<Did>> {
        let inputs = self.inputs(day, kind)?;
        let mut next = self.state.vault.clone();
        let sealed = close(&mut next, &self.journal, kind, &inputs)?;
        let proposal = Close::from(&sealed.public);
        let expected = self
            .chain
            .view("close_statement", proposal.args(Args::new().felt(kind)));
        let statement = sealed.statement.hash();
        ensure!(
            expected?.fr()? == statement,
            "the vault expects another statement"
        );
        let computed = Computed {
            name: format!("{day}-{kind}"),
            circuit: "close",
            bulletin: sealed.bulletin,
            statement,
            witness: sealed.witness,
        };
        let (done, proof) = self.settle(&computed)?;
        if done.is_some() {
            return Ok(done);
        }
        let start = self.state.status.effective_at;
        if kind == SEAL && self.state.now < start + self.state.setting("clock.challenge_end") {
            return Ok(None);
        }
        let entry = if kind == SEAL { "seal" } else { "close_missed" };
        let args = proposal.args(Args::new()).felts(&proof);
        self.send(
            &format!("close-{}", computed.name),
            &self.network.operators[0],
            entry,
            args,
        )
    }

    /// Stores the bulletin, lets the replicas attest and proves. Returns the
    /// proof once nothing of this is left to do.
    fn settle(&self, computed: &Computed) -> Result<(Option<Did>, Vec<Felt>)> {
        let name = &computed.name;
        let stored = format!("stored/{name}");
        if self.journal.read::<bool>(&stored)?.is_none() {
            for replica in &self.replicas {
                if keep(replica, &computed.bulletin)? {
                    self.journal.changed()?;
                }
            }
            self.journal.write(&stored, &true)?;
            return Ok((did(format!("store-{name}")), vec![]));
        }
        for (r, replica) in self.network.replicas.iter().take(QUORUM).enumerate() {
            let args = Args::new().wide(computed.statement);
            let done = self.send(&format!("attest-{name}-{r}"), replica, "attest", args)?;
            if done.is_some() {
                return Ok((done, vec![]));
            }
        }
        let file = format!("proofs/{name}");
        if let Some(words) = self.journal.read(&file)? {
            return Ok((None, words));
        }
        let proof = self.prover.prove(computed.circuit, &computed.witness)?;
        self.journal.write(&file, &proof.words)?;
        let done = Did {
            what: format!("prove-{name}"),
            gas: None,
            seconds: Some(proof.seconds),
        };
        Ok((Some(done), proof.words))
    }

    // After a freeze.

    fn frozen(&mut self) -> Result<Option<Did>> {
        if let Some(done) = self.scores(false)? {
            return Ok(Some(done));
        }
        let s = &self.state;
        let next = s.decisions.values().find(|d| !d.settled);
        if let Some(next) = next {
            let posted = next.posted.clone();
            return self.award(&posted);
        }
        let cutoff = s.status.frozen_at + s.setting("clock.grace");
        if s.now >= cutoff && s.funding > 0 {
            return self.send(
                "refund-funding",
                &self.network.funder,
                "refund_funding",
                Args::new(),
            );
        }
        Ok(None)
    }
    fn award(&self, posted: &Posted) -> Result<Option<Did>> {
        let number = posted.decision.number;
        let mut next = self.state.vault.clone();
        let awarded = award(&mut next, &self.journal, posted)?;
        let roots = |args: Args| {
            args.wide(awarded.public.batch)
                .wide(awarded.public.bulletin)
        };
        let args = || roots(Args::new().felt(number));
        let statement = awarded.statement.hash();
        let expected = self.chain.view("award_statement", args())?.fr()?;
        ensure!(expected == statement, "the vault expects another statement");
        let computed = Computed {
            name: format!("award-{number}"),
            circuit: "award",
            bulletin: awarded.bulletin,
            statement,
            witness: awarded.witness,
        };
        let (done, proof) = self.settle(&computed)?;
        if done.is_some() {
            return Ok(done);
        }
        self.send(
            &computed.name,
            &self.network.operators[0],
            "award",
            args().felts(&proof),
        )
    }
}
