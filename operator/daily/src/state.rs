//! The operators' state, rebuilt from the chain and the journal.
use crate::journal::Journal;
use anyhow::{ensure, Context, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vault_kit::catalog::Catalogs;
use vault_kit::chain::{Chain, Happened};
use vault_kit::protocol::{Close, Event, Mode, Profile, Status, EXIT};
use vault_model::field::Fr;
use vault_model::leaving::Public;
use vault_model::text;
use vault_model::vault::{Awarded, Posted, Sealed, Today, Vault};

/// The inputs of a close that the chain does not show.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inputs {
    pub today: Today,
    /// Claimed markers that an exit had used.
    #[serde(with = "text")]
    pub spent: Vec<Fr>,
}

#[derive(Clone, Debug)]
pub struct Waiting {
    pub posted: Posted,
    pub time: u64,
    pub settled: bool,
}

#[derive(Clone)]
pub struct State {
    pub profile: Profile,
    pub vault: Vault,
    pub catalogs: Catalogs,
    pub status: Status,
    pub now: u64,
    /// By number.
    pub decisions: BTreeMap<u64, Waiting>,
    /// Money for the open day.
    pub funding: u64,
    /// The next day whose lock has not passed.
    uncut: u64,
    /// Events already applied.
    seen: usize,
    left: Vec<Fr>,
}

pub fn inputs_file(day: u64, kind: u64) -> String {
    format!("days/{day}/inputs-{kind}")
}
pub fn scores_file(root: Fr) -> String {
    format!("scores/{root}")
}

/// Computes a close. The same inputs always give the same bulletin.
pub fn close(vault: &mut Vault, journal: &Journal, kind: u64, inputs: &Inputs) -> Result<Sealed> {
    vault.markers.extend(&inputs.spent);
    vault.draw = journal.draw(&format!("close-{}-{kind}", vault.book.day()));
    vault.close(&inputs.today).map_err(Error::msg)
}
pub fn award(vault: &mut Vault, journal: &Journal, posted: &Posted) -> Result<Awarded> {
    vault.draw = journal.draw(&format!("award-{}", posted.decision.number));
    vault.late(posted).map_err(Error::msg)
}

impl State {
    pub fn new(chain: &Chain) -> Result<Self> {
        let profile = chain.profile()?;
        let settings = profile.settings.clone();
        let first = chain.first_day(settings.get("clock.day"))?;
        let [address, asset] = [chain.vault, profile.token].map(vault_kit::felts::fr);
        let public = Public::new(settings, chain.id(), address, asset);
        ensure!(public.ctx == profile.ctx, "the vault has another context");
        Ok(Self {
            catalogs: Catalogs::new(public.shape, first),
            // Every use sets its own source of random values.
            vault: Vault::new(public, first, vault_model::vault::Draw::new("")),
            status: chain.status()?,
            now: 0,
            profile,
            decisions: BTreeMap::new(),
            funding: 0,
            uncut: first,
            seen: 0,
            left: vec![],
        })
    }
    pub fn setting(&self, name: &str) -> u64 {
        self.profile.settings.get(name)
    }
    pub fn frozen(&self) -> bool {
        self.status.mode == Mode::Frozen
    }
    pub fn lock_of(&self, day: u64) -> u64 {
        day * self.setting("clock.day") + self.setting("clock.lock")
    }

    /// Applies what has happened since the last call.
    pub fn refresh(&mut self, chain: &Chain, journal: &Journal) -> Result<()> {
        let history = chain.history()?;
        (self.now, self.status) = (chain.now()?, chain.status()?);
        for happened in &history[self.seen..] {
            self.cut(happened.time, journal);
            self.apply(happened, journal)
                .with_context(|| format!("{:?}", happened.event))?;
        }
        self.cut(self.now, journal);
        if self.seen < history.len() {
            self.seen = history.len();
            self.check(chain)?;
        }
        Ok(())
    }

    /// Fixes the keys and notes of every lock time that has passed.
    fn cut(&mut self, time: u64, journal: &Journal) {
        self.uncut = self.uncut.max(self.vault.book.day());
        while self.vault.book.frozen.is_none() && time >= self.lock_of(self.uncut) {
            self.vault.draw = journal.draw(&format!("lock-{}", self.uncut));
            self.vault.lock(self.uncut);
            self.uncut += 1;
        }
    }

    fn apply(&mut self, happened: &Happened, journal: &Journal) -> Result<()> {
        match &happened.event {
            Event::Keys(leaf) => {
                self.vault.keys_changed(*leaf).map_err(Error::msg)?;
            }
            Event::Catalog { day, entries } => self.catalogs.publish(*day, entries)?,
            Event::Funded { amount, .. } => self.funding += amount,
            Event::Decision {
                number,
                correction,
                scores,
                ..
            } => {
                let posted: Option<Posted> = journal.read(&scores_file(*scores))?;
                let mut posted = posted.context("these scores are not in the journal")?;
                posted.decision.number = *number;
                let known = self.decisions.get(number);
                let time = known.map_or(happened.time, |w| w.time);
                if correction.is_some() && known.is_none() {
                    let funded = self.vault.fund_correction(&posted, happened.time);
                    funded.map_err(Error::msg)?;
                }
                let waiting = Waiting {
                    posted,
                    time,
                    settled: false,
                };
                self.decisions.insert(*number, waiting);
            }
            Event::Closed {
                day, kind, close, ..
            } => {
                let inputs: Option<Inputs> = journal.read(&inputs_file(*day, *kind))?;
                let inputs = inputs.context("this close is not in the journal")?;
                let sealed = self::close(&mut self.vault, journal, *kind, &inputs)?;
                ensure!(
                    *close == Close::from(&sealed.public),
                    "the vault closed another day"
                );
                for posted in &inputs.today.decisions {
                    self.settle(posted.decision.number);
                }
                self.funding = 0;
            }
            Event::Awarded {
                number, bulletin, ..
            } => {
                let posted = self
                    .decisions
                    .get(number)
                    .context("decision")?
                    .posted
                    .clone();
                let awarded = award(&mut self.vault, journal, &posted)?;
                ensure!(awarded.bulletin.root == *bulletin, "another award");
                if posted.decision.day == self.vault.book.day() {
                    self.funding = 0;
                }
                self.settle(*number);
            }
            Event::Leaf { commitments, .. } => self.left.clone_from(commitments),
            Event::Paid {
                kind: EXIT, amount, ..
            } => {
                let left = std::mem::take(&mut self.left);
                self.vault.exit_unseen(*amount, &left).map_err(Error::msg)?;
            }
            Event::Paid { kind: 0, .. } => {
                self.vault.book.refund().map_err(Error::msg)?;
                self.funding = 0;
            }
            Event::Freeze => {
                let catalog = self.catalogs.of(self.vault.book.day())?;
                let frozen = self.vault.freeze(&catalog, self.funding);
                frozen.map_err(Error::msg)?;
            }
            _ => {}
        }
        Ok(())
    }
    fn settle(&mut self, number: u64) {
        if let Some(decision) = self.decisions.get_mut(&number) {
            decision.settled = true;
        }
    }

    /// The vault on the chain and the model agree on every root and total.
    pub fn check(&self, chain: &Chain) -> Result<()> {
        let (model, book, status) = (&self.vault, &self.vault.book, chain.status()?);
        book.check().map_err(Error::msg)?;
        let custody = chain.custody()?;
        let key_root = chain.view("key_root", Default::default())?.fr()?;
        let note_root = chain.view("note_tree", Default::default())?.fr()?;
        ensure!(status.ledger == model.ledger(), "ledger root");
        ensure!(
            (status.day, status.sequence) == (book.day(), model.sequence),
            "day"
        );
        ensure!(key_root == model.key_root(), "key root");
        ensure!(note_root == model.note_root(), "note root");
        ensure!(
            (custody.total, custody.paid_out) == (book.total, book.paid_out),
            "totals"
        );
        ensure!(custody.funding == self.funding, "funding");
        let corrections: u64 = book.corrections.values().map(|c| c.1).sum();
        ensure!(custody.corrections == corrections, "corrections");
        let held = chain.balance(self.profile.token, chain.vault)?;
        ensure!(held == custody.held(), "custody");
        Ok(())
    }
}
