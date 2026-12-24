//! What a member does. Everything here is proved on the member's own computer
//! and sent from the member's own account.
use crate::archive::Archive;
use crate::chain::{call, Chain, Key, Receipt};
use crate::felts::{felt, Args};
use crate::intake::{Desk, Promised, Request};
use crate::member::{random, Backup};
use crate::protocol::{exit_args, keys_args};
use crate::prover::{Proof, Prover};
use crate::wallet::{Own, Wallet};
use anyhow::{bail, ensure, Context, Error, Result};
use serde_json::Value;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use vault_model::encoding::{credit, usable, Entry};
use vault_model::field::{fr, small, Fr};
use vault_model::leaving::{Collected, Left};
use vault_model::rules::{fee, CLAIM, ENTER, REDEEM, SEED, TRANSFER, WITHDRAW};
use vault_model::vault::{Note, Placed, Request as Ask};

/// A transaction with a proof.
#[derive(Clone, Copy, Debug)]
pub struct Proved {
    pub receipt: Receipt,
    pub amount: u64,
    /// Time of the proof.
    pub seconds: f64,
}

/// An order in the member's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Seed {
        node: usize,
        amount: u64,
    },
    Enter {
        node: usize,
        amount: u64,
    },
    Redeem {
        node: usize,
        amount: u64,
    },
    Transfer {
        node: usize,
        amount: u64,
        to: usize,
    },
    /// Moves vested rewards into the account.
    Claim {
        position: u64,
        amount: u64,
    },
    Withdraw {
        amount: u64,
        to: Fr,
    },
}

/// What an order costs and gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    pub amount: u64,
    pub fee: u64,
    /// Principal in the node afterwards. It can be redeemed one for one.
    pub principal: u64,
    /// The backers' part of the owner's earnings in hundredths of a percent, and
    /// how many days their shares vest.
    pub earnings: Option<(u64, u64)>,
}

impl fmt::Display for Quote {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Amount {}, fee {}.", self.amount, self.fee)?;
        if self.principal > 0 {
            write!(f, " Principal {}, redeemable one for one.", self.principal)?;
        }
        if let Some((part, days)) = self.earnings {
            write!(
                f,
                " Backers together get {}.{:02}% of the owner's earnings, vesting over {days} days. \
                 It may be zero.",
                part / 100,
                part % 100
            )?;
        }
        Ok(())
    }
}

/// What leaving paid, and what is still locked.
#[derive(Clone, Debug, Default)]
pub struct Departure {
    pub paid: Vec<(&'static str, Proved)>,
    /// Amount and the day on which all of it is free.
    pub locked: Vec<(u64, u64)>,
}

/// The proof of a new member. The catalog role submits it.
pub fn enrol(backup: &Backup, prover: &Prover) -> Result<(Request, f64)> {
    let chain = backup.place.chain()?;
    let index = chain.view("members", Args::new())?.number()? as usize;
    let member = backup.member(index, 1);
    let witness = chain.public()?.keys_witness(index, &member, None);
    let proof = prover.prove("keys", &witness)?;
    let request = Request::Enrol {
        keys: member.leaf(),
        proof: proof.words,
    };
    Ok((request, proof.seconds))
}

/// Proves that the locked day leaves out a promised order. The vault then
/// cancels the day.
pub fn contest(
    backup: &Backup,
    archive: &Archive,
    promised: &Promised,
    prover: &Prover,
) -> Result<Proved> {
    let chain = backup.place.chain()?;
    let status = chain.status()?;
    ensure!(
        status.day == promised.day && status.inbox != fr(0u64),
        "day {} is not locked now",
        promised.day
    );
    let inbox = archive.slots(promised.day, status.inbox)?;
    let slot = promised.slot as usize;
    ensure!(
        inbox.get(slot).context("no such slot")? != &promised.leaf,
        "the locked day holds this order"
    );
    let proof = prover.prove("challenge", &challenge(&chain, &inbox, promised)?)?;
    let calls = vec![call(
        chain.vault,
        "challenge",
        Args::new().felts(&proof.words),
    )];
    Ok(Proved {
        receipt: chain.submit(&backup.account, calls)?,
        amount: 0,
        seconds: proof.seconds,
    })
}
/// The input of the proof that `inbox` leaves out a promised order.
pub fn challenge(chain: &Chain, inbox: &[Fr], promised: &Promised) -> Result<Value> {
    let keys = chain.promise_keys()?.try_into();
    let keys = keys.map_err(|_| Error::msg("not three operators"))?;
    let slot = (promised.slot as usize, promised.leaf);
    let public = chain.public()?;
    Ok(public.challenge_witness(promised.day, inbox, slot, &promised.promises, keys))
}

impl Wallet {
    fn who(&self) -> &Key {
        &self.backup.account
    }
    fn send(&self, name: &str, args: Args, proof: Proof, amount: u64) -> Result<Proved> {
        let args = args.felts(&proof.words);
        let calls = vec![call(self.chain.vault, name, args)];
        Ok(Proved {
            receipt: self.chain.submit(self.who(), calls)?,
            amount,
            seconds: proof.seconds,
        })
    }

    /// Replaces the member's keys with those of the next epoch.
    pub fn change_keys(&self, prover: &Prover) -> Result<Proved> {
        let old = self.member()?;
        let new = self.backup.member(old.index, old.epoch + 1);
        let witness = self.public.keys_witness(old.index, &new, Some(old));
        let args = keys_args(Args::new().felt(old.index as u64), &new.leaf());
        self.send("change_keys", args, prover.prove("keys", &witness)?, 0)
    }

    /// Pays into the vault and tells the operators who the money is for. The
    /// next close credits it.
    pub fn deposit(&self, amount: u64, desk: &Desk) -> Result<Receipt> {
        let (salt, b) = (random()?, self.backup.b());
        desk.send(&Request::Deposit {
            member: self.member()?.index,
            salt,
        })?;
        let allow = Args::new().felt(self.chain.vault).felt(amount).felt(0u64);
        let args = Args::new().felt(amount).wide(credit(b, salt).hash());
        let calls = vec![
            call(self.profile.token, "approve", allow),
            call(self.chain.vault, "deposit", args),
        ];
        self.chain.submit(self.who(), calls)
    }

    fn entry(&mut self, node: usize) -> Result<Entry> {
        let entries = self.catalogs.of(self.status.day)?;
        entries.get(node).copied().context("no such node")
    }
    pub fn quote(&mut self, intent: &Intent) -> Result<Quote> {
        let (node, amount) = match *intent {
            Intent::Seed { node, amount }
            | Intent::Enter { node, amount }
            | Intent::Redeem { node, amount }
            | Intent::Transfer { node, amount, .. } => (Some(node), amount),
            Intent::Claim { amount, .. } | Intent::Withdraw { amount, .. } => (None, amount),
        };
        let entry = node.map(|n| self.entry(n)).transpose()?;
        let opens = matches!(intent, Intent::Seed { .. } | Intent::Enter { .. });
        let fee = match intent {
            Intent::Enter { .. } => fee(amount, entry.as_ref()),
            _ => 0,
        };
        Ok(Quote {
            amount,
            fee,
            principal: if opens { amount - fee } else { 0 },
            earnings: entry.filter(|_| opens).map(|e| (e.payback, e.duration)),
        })
    }

    /// An order for the open day, signed by this member. A seed or a transfer
    /// also needs the signature of the owner or the recipient.
    pub fn order(&mut self, intent: &Intent) -> Result<Placed> {
        let quote = self.quote(intent)?;
        let day = self.status.day;
        let settings = &self.profile.settings;
        let lock = day * settings.get("clock.day") + settings.get("clock.lock");
        ensure!(self.now < lock, "day {day} is locked, wait for its close");
        let time = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let mut ask = Ask {
            day,
            // Must grow from order to order within a day.
            number: time.as_micros() as u64,
            amount: quote.amount,
            ..Ask::default()
        };
        let mut note = None;
        match *intent {
            Intent::Seed { node, .. } => {
                let owner = self.entry(node)?.owner.checked_sub(1);
                (ask.action, ask.node) = (SEED, node);
                ask.recipient = fr(owner.context("the node has no owner")?);
            }
            Intent::Enter { node, .. } => (ask.action, ask.node) = (ENTER, node),
            Intent::Redeem { node, .. } => (ask.action, ask.node) = (REDEEM, node),
            Intent::Transfer { node, to, .. } => {
                (ask.action, ask.node) = (TRANSFER, node);
                ask.recipient = fr(to as u64);
            }
            Intent::Claim { position, .. } => {
                ask.action = CLAIM;
                let own = self.notes.iter().find(|n| n.position == position);
                note = Some(own.context("no such reward")?.note.clone());
            }
            Intent::Withdraw { to, .. } => {
                (ask.action, ask.recipient) = (WITHDRAW, to);
                self.usable(to)?;
            }
        }
        ask.minimum = quote.principal;
        let entry = match ask.action <= TRANSFER {
            true => Some(self.entry(ask.node)?),
            false => None,
        };
        let position = match *intent {
            Intent::Claim { position, .. } => position,
            _ => 0,
        };
        let (ctx, me) = (self.public.ctx, self.member()?);
        let note = note.as_ref().map(|n| (position, n));
        let mut placed = Placed::new(ctx, me, &ask, entry.as_ref(), note, random()?);
        placed.sign(ctx, me);
        if self.agrees(&placed) {
            placed.cosign(ctx, me);
        }
        Ok(placed)
    }
    /// Whether this member is the second signer that an order names.
    fn agrees(&self, placed: &Placed) -> bool {
        let two = [SEED, TRANSFER].map(fr).contains(&placed.order.action);
        let me = self.member.as_ref().map(|m| m.index as u64);
        two && me.is_some() && small(placed.order.recipient) == me
    }
    /// Signs an order in which another member names this one.
    pub fn agree(&self, placed: &mut Placed) -> Result<()> {
        ensure!(self.agrees(placed), "the order does not name this member");
        placed.cosign(self.public.ctx, self.member()?);
        Ok(())
    }
    fn usable(&self, to: Fr) -> Result<()> {
        let (vault, asset) = (self.public.address, self.public.asset);
        ensure!(usable(to, vault, asset), "money cannot be sent there");
        Ok(())
    }

    /// Notes that still pay something.
    pub fn open_notes(&self) -> impl Iterator<Item = &Own> {
        self.notes.iter().filter(|n| !n.spent)
    }
    pub fn tickets(&self) -> impl Iterator<Item = &Own> {
        let ticket = |n: &&Own| matches!(n.note, Note::Ticket { .. });
        self.open_notes().filter(ticket)
    }
    /// What a note pays today, and the day on which all of it is free.
    pub fn available(&self, own: &Own) -> (u64, u64) {
        let ended = self.ended();
        match &own.note {
            Note::Grant(g) => {
                let paying = g.amounts.iter().zip(&g.durations).filter(|(a, _)| **a > 0);
                let days = paying.map(|(_, t)| *t).max().unwrap_or(0);
                (g.available(ended), g.day + 1 + days)
            }
            other => (other.worth(), ended),
        }
    }

    pub fn collected(&self, own: &Own) -> Result<Collected> {
        let paid = self.public.collect(self.member()?, own.position, &own.note);
        paid.map_err(Error::msg)
    }
    /// Pays a ticket to the address it was issued for.
    pub fn collect(&self, own: &Own, prover: &Prover) -> Result<Proved> {
        let paid = self.collected(own)?;
        let proof = prover.prove("collect", &paid.witness)?;
        self.send("collect", collect_args(&paid), proof, paid.amount)
    }

    pub fn send_exit(&self, left: &Left, prover: &Prover) -> Result<Proved> {
        let proof = prover.prove("exit", &left.witness)?;
        self.send("exit", exit_args(&left.public), proof, left.public.amount)
    }
    /// An exit that takes all that the notes pay today.
    pub fn notes_exit(&self, notes: &[&Own], to: Fr) -> Result<Left> {
        self.usable(to)?;
        let rights: Vec<_> = notes.iter().map(|n| (n.position, n.note.clone())).collect();
        let amount = notes.iter().map(|n| self.available(n).0).sum();
        let left = self
            .public
            .exit_notes(self.member()?, &rights, amount, self.now, to);
        left.map_err(Error::msg)
    }
    /// Pays the vested part of all rewards directly, without the operators.
    pub fn rewards(&self, to: Fr, prover: &Prover) -> Result<Vec<Proved>> {
        let paying = |n: &&Own| !matches!(n.note, Note::Ticket { .. }) && self.available(n).0 > 0;
        let notes: Vec<_> = self.open_notes().filter(paying).collect();
        let groups = notes.chunks(self.public.shape.exit_notes);
        let pay = |group: &[&Own]| self.send_exit(&self.notes_exit(group, to)?, prover);
        groups.map(pay).collect()
    }

    /// Asks for the whole account through the public queue. The next close has
    /// to turn it into a ticket.
    pub fn forced_exit(&self, to: Fr, prover: &Prover) -> Result<Proved> {
        self.usable(to)?;
        let left = self.public.exit_request(self.member()?, self.now, to);
        self.send_exit(&left.map_err(Error::msg)?, prover)
    }

    /// Takes everything out that can leave today, with nobody's help.
    pub fn leave(&self, to: Fr, prover: &Prover) -> Result<Departure> {
        if !self.frozen() {
            bail!("the vault is running, ask for a forced exit instead");
        }
        let mut out = Departure::default();
        for paid in &self.deposits {
            let calls = vec![call(
                self.chain.vault,
                "refund",
                Args::new().felt(paid.number),
            )];
            let proved = Proved {
                receipt: self.chain.submit(self.who(), calls)?,
                amount: paid.amount,
                seconds: 0.0,
            };
            out.paid.push(("deposit", proved));
        }
        for own in self.tickets() {
            out.paid.push(("ticket", self.collect(own, prover)?));
        }
        if let Some(holding) = &self.holding {
            let all = u64::try_from(holding.account.all())?;
            if all > 0 {
                let me = self.member()?;
                let left = self.public.exit_account(me, holding, all, self.now, to);
                let paid = self.send_exit(&left.map_err(Error::msg)?, prover)?;
                out.paid.push(("account", paid));
            }
        }
        let paid = self.rewards(to, prover)?;
        out.paid.extend(paid.into_iter().map(|p| ("rewards", p)));
        for own in self.open_notes() {
            let (now, day) = self.available(own);
            if own.note.worth() > now {
                out.locked.push((own.note.worth() - now, day));
            }
        }
        Ok(out)
    }
}

pub fn collect_args(paid: &Collected) -> Args {
    Args::new()
        .wide(paid.notes)
        .wide(paid.marker)
        .felt(paid.amount)
        .felt(felt(paid.destination))
}
