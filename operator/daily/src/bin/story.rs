//! The whole life of a new vault with real proofs: `story FOLDER`, after the
//! vault was deployed from there. It prints one line for each step.
//!
//! On a local network it goes back in time to do the important days twice, and
//! ends after all rewards have vested. Sepolia and its copy allow neither, so
//! there it does every day once and ends when the members have left with what is
//! free.
use anyhow::{bail, ensure, Context, Result};
use daily::journal::Stopped;
use daily::network::{strk, Network};
use daily::office::{Scores, Terms};
use daily::program::{Did, Next, Program};
use serde_json::Value;
use starknet_rust::core::types::{Call, Felt};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use vault_kit::actions::{challenge, collect_args, contest, enrol, Intent, Proved};
use vault_kit::archive::Archive;
use vault_kit::chain::{call, Gas, Key, Refused};
use vault_kit::felts::{felt, Args};
use vault_kit::files;
use vault_kit::intake::{Promised, Reply, Request};
use vault_kit::member::{random, Backup};
use vault_kit::protocol::Custody;
use vault_kit::wallet::Wallet;
use vault_model::field::{fr, Fr};
use vault_model::leaving::Collected;
use vault_model::vault::Placed;

/// Test tokens for each member and the funder.
const GIFT: u64 = 40_000_000;
/// Far more lasting changes than the program makes without a pause.
const MOST_STOPS: u32 = 200;
/// Members by position. The first owns node 0, the second backs it from the
/// start, the third enters later and the last only contributes.
const OWNER: usize = 0;
const SEEDER: usize = 1;
const BACKER: usize = 2;
const WORKER: usize = 3;

struct Story {
    folder: PathBuf,
    network: Network,
    program: Program,
    backups: Vec<Backup>,
    /// Stop the program at every lasting change and start it again.
    interrupted: bool,
    /// Requests that the program has not answered yet, with their orders.
    asked: Vec<(String, Option<Placed>)>,
}

fn line(what: &str, gas: Option<Gas>, seconds: Option<f64>) {
    let what = what.into();
    println!("{}", Did { what, gas, seconds });
}

/// Where a member wants to be paid. No two payments share an address.
fn address(member: usize, number: u64) -> Fr {
    fr(0x1000 * (member as u64 + 1) + number)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).map(PathBuf::from).collect();
    let [folder] = &args[..] else {
        bail!("story FOLDER");
    };
    Story::new(folder, Network::open(folder)?)?.tell()
}

impl Story {
    fn new(folder: &Path, network: Network) -> Result<Self> {
        let backup = |account: &Key| {
            Ok(Backup {
                place: network.deployment.place.clone(),
                seed: random()?,
                account: *account,
            })
        };
        let backups = network.members.iter().map(backup).collect::<Result<_>>()?;
        Ok(Self {
            folder: folder.into(),
            program: Program::open(folder)?,
            network,
            backups,
            interrupted: false,
            asked: vec![],
        })
    }

    // The program.

    /// Lets the program do all that is due. Returns when it needs to look again.
    fn run(&mut self) -> Result<u64> {
        let mut stops = 0;
        loop {
            if self.interrupted {
                self.program = Program::open(&self.folder)?;
                self.program.journal.limit.set(Some(1));
            }
            match self.program.step() {
                Ok(Next::Did(did)) => println!("{did}"),
                Ok(Next::Wait(until)) => {
                    if stops > 0 {
                        line(&format!("stopped and started {stops} times"), None, None);
                    }
                    self.program.journal.limit.set(None);
                    return Ok(until);
                }
                Err(e) if e.is::<Stopped>() => {
                    stops += 1;
                    ensure!(stops < MOST_STOPS, "no progress in {stops} starts: {e}");
                }
                Err(e) => return Err(e),
            }
        }
    }
    fn day(&self) -> Result<u64> {
        Ok(self.program.chain.status()?.day)
    }
    /// A time of the vault's clock on a day.
    fn at(&self, day: u64, name: &str) -> u64 {
        day * self.clock("clock.day") + self.clock(name)
    }
    fn clock(&self, name: &str) -> u64 {
        self.program.state.vault.public.settings.get(name)
    }
    /// Shortly after a day starts.
    fn start_of(&self, day: u64) -> u64 {
        let length = self.clock("clock.day");
        day * length + length / 24
    }
    /// Runs and checks that every request got what it asked for.
    fn answer(&mut self) -> Result<Vec<Promised>> {
        self.run()?;
        let public = &self.program.state.vault.public;
        let keys = self.program.chain.promise_keys()?;
        let mut promises = vec![];
        for (id, placed) in std::mem::take(&mut self.asked) {
            let reply = self.program.desk.answer(&id)?.context("no answer")?;
            match placed {
                Some(placed) => promises.push(Promised::new(placed, reply, public, &keys)?),
                None => ensure!(matches!(reply, Reply::Done), "{reply:?}"),
            }
        }
        Ok(promises)
    }
    /// Runs until the open day is closed.
    fn close(&mut self) -> Result<()> {
        let day = self.day()?;
        self.answer()?;
        loop {
            let until = self.run()?;
            if self.day()? > day {
                line(&format!("day {day} is closed"), None, None);
                return self.check();
            }
            let deadline = self.program.state.status.deadline;
            ensure!(until <= deadline, "day {day} does not close");
            self.network.move_to(until)?;
        }
    }
    /// Starts the next day. A first day that is already under way goes by
    /// without anybody.
    fn morning(&mut self) -> Result<u64> {
        if self.program.chain.status()?.sequence == 0
            && self.program.chain.now()? > self.start_of(self.day()?)
        {
            println!("-- the first day is under way, so it stays empty");
            self.close()?;
        }
        let day = self.day()?;
        self.network.move_to(self.start_of(day))?;
        println!("-- day {day}");
        Ok(day)
    }
    /// The vault and the model agree, and the model covers every unit.
    fn check(&mut self) -> Result<()> {
        let program = &mut self.program;
        program.state.refresh(&program.chain, &program.journal)?;
        program.state.check(&program.chain)
    }

    // The members.

    fn wallet(&self, member: usize) -> Result<Wallet> {
        Wallet::open(
            &self.backups[member],
            &Archive(self.program.replicas.clone()),
        )
    }
    fn paid(&mut self, what: &str, paid: &Proved) -> Result<()> {
        let what = format!("{what}: {}", paid.amount);
        line(&what, Some(paid.receipt.gas), Some(paid.seconds));
        self.check()
    }
    fn enrol(&mut self, member: usize) -> Result<()> {
        let (request, seconds) = enrol(&self.backups[member], &self.program.prover)?;
        line(
            &format!("member {member} asks to enrol"),
            None,
            Some(seconds),
        );
        self.asked.push((self.program.desk.send(&request)?, None));
        self.answer()?;
        self.check()
    }
    fn deposit(&mut self, member: usize, amount: u64) -> Result<()> {
        let paid = self.wallet(member)?.deposit(amount, &self.program.desk)?;
        line(
            &format!("member {member} deposits {amount}"),
            Some(paid.gas),
            None,
        );
        self.check()
    }
    fn send(&mut self, placed: Placed) -> Result<()> {
        let request = Request::Order(Box::new(placed.clone()));
        let id = self.program.desk.send(&request)?;
        self.asked.push((id, Some(placed)));
        Ok(())
    }
    fn order(&mut self, member: usize, intent: Intent) -> Result<()> {
        let mut wallet = self.wallet(member)?;
        println!(
            "member {member}: {intent:?}\n    {}",
            wallet.quote(&intent)?
        );
        let placed = wallet.order(&intent)?;
        self.send(placed)
    }
    /// An order that a second member has to sign.
    fn order_with(&mut self, member: usize, second: usize, intent: Intent) -> Result<()> {
        let mut wallet = self.wallet(member)?;
        println!(
            "member {member}: {intent:?}\n    {}",
            wallet.quote(&intent)?
        );
        let mut placed = wallet.order(&intent)?;
        self.wallet(second)?.agree(&mut placed)?;
        self.send(placed)
    }
    /// The last thing the vault did with a member's orders.
    fn accepted(&self, member: usize) -> Result<()> {
        let wallet = self.wallet(member)?;
        let (day, daily) = wallet.days.last().context("no record")?;
        let done: Vec<_> = daily.orders.iter().flatten().collect();
        ensure!(!done.is_empty(), "no order of member {member} on day {day}");
        ensure!(done.iter().all(|d| d.reason == 0), "{done:?}");
        Ok(())
    }

    fn score(&self, day: u64, points: [u64; 4], correction: Option<u64>) -> Result<()> {
        let kind = if correction.is_some() {
            "-correction"
        } else {
            ""
        };
        let scores = Scores {
            day,
            points: points.to_vec(),
            correction,
        };
        self.program.office.score(&format!("{day}{kind}"), &scores)
    }

    fn refused(&self, what: &str, who: usize, calls: Vec<Call>, reason: &str) -> Result<()> {
        let sent = self.program.chain.submit(&self.backups[who].account, calls);
        let Err(error) = sent else {
            bail!("{what} was accepted");
        };
        let why = error.downcast_ref::<Refused>().map(|r| r.0.as_str());
        let why = why.filter(|why| why.contains(reason));
        let why = why.with_context(|| format!("{what}: {error:#}"))?;
        println!("{what} is refused: {}", &why[..why.len().min(80)]);
        Ok(())
    }

    fn tell(&mut self) -> Result<()> {
        let token = self.network.deployment.token;
        let owner = self.network.payer;
        let give = |m: &Backup| {
            let args = Args::new().felt(m.account.address).felt(GIFT).felt(0u64);
            call(token, "transfer", args)
        };
        let mut calls: Vec<_> = self.backups.iter().map(give).collect();
        let funder = Backup {
            account: self.network.funder,
            ..self.backups[0].clone()
        };
        calls.push(give(&funder));
        self.program.chain.submit(&owner, calls)?;

        let first = self.morning()?;
        self.enrol(OWNER)?;
        self.enrol(SEEDER)?;
        self.deposit(SEEDER, 5_000_000)?;
        self.deposit(OWNER, 1_000_000)?;
        self.program.office.fund(first, 900)?;
        let round = Terms::Round {
            node: 0,
            owner: OWNER as u64,
            seeder: SEEDER as u64,
            number: 1,
            fee: 2_000,
            payback: 3_500,
        };
        self.program.office.publish(first + 1, &[round])?;
        self.twice(Self::close)?;

        self.morning()?;
        self.enrol(BACKER)?;
        self.enrol(WORKER)?;
        self.deposit(BACKER, 3_000_000)?;
        self.program.office.fund(first + 1, 8_000_000)?;
        let (node, amount) = (0, 2_000_000);
        self.order_with(SEEDER, OWNER, Intent::Seed { node, amount })?;
        self.close()?;
        self.accepted(SEEDER)?;

        self.morning()?;
        self.score(first + 1, [1, 0, 0, 0], None)?;
        self.program.office.fund(first + 2, 8_000_000)?;
        let amount = 1_000_000;
        self.order(BACKER, Intent::Enter { node, amount })?;
        self.close()?;
        self.accepted(BACKER)?;

        self.morning()?;
        self.program.office.fund(first + 3, 4_000_000)?;
        let (amount, to) = (300_000, OWNER);
        self.order_with(BACKER, OWNER, Intent::Transfer { node, amount, to })?;
        let amount = 500_000;
        self.order(SEEDER, Intent::Redeem { node, amount })?;
        self.close()?;
        self.accepted(BACKER)?;
        self.accepted(SEEDER)?;

        // The scores of the day before last come late.
        self.morning()?;
        self.score(first + 2, [3, 0, 0, 1], None)?;
        let (amount, to) = (400_000, address(SEEDER, 0));
        self.order(SEEDER, Intent::Withdraw { amount, to })?;
        let wallet = self.wallet(SEEDER)?;
        let fees = wallet.open_notes().next().context("no share of a fee")?;
        let (position, (amount, _)) = (fees.position, wallet.available(fees));
        self.order(SEEDER, Intent::Claim { position, amount })?;
        self.twice(Self::close)?;
        self.accepted(SEEDER)?;
        let paid = self.collect(SEEDER, true)?;

        // Nobody locks this day, so its order expires and its deposit counts.
        let day = self.morning()?;
        self.deposit(WORKER, 1_000_000)?;
        let amount = 100_000;
        self.order(BACKER, Intent::Redeem { node, amount })?;
        let before = self.wallet(BACKER)?.holding.context("account")?.account;
        self.twice(|s| {
            s.answer()?;
            s.network.move_to(s.at(day, "clock.challenge_end"))?;
            s.close()
        })?;
        let after = self.wallet(BACKER)?.holding.context("account")?.account;
        ensure!(before == after, "a missed day carried out an order");

        // The operators leave a promised order out of the day.
        self.morning()?;
        self.order(BACKER, Intent::Redeem { node, amount })?;
        self.order(SEEDER, Intent::Redeem { node, amount })?;
        let before = self.balances()?;
        self.twice(Self::contested)?;
        ensure!(
            before == self.balances()?,
            "a cancelled day changed a balance"
        );

        self.morning()?;
        let wallet = self.wallet(BACKER)?;
        self.paid(
            "the backer changes keys",
            &wallet.change_keys(&self.program.prover)?,
        )?;
        let wallet = self.wallet(WORKER)?;
        let asked = wallet.forced_exit(address(WORKER, 0), &self.program.prover)?;
        self.paid("the worker asks for a forced exit", &asked)?;
        self.rewards(OWNER)?;
        self.score(first + 2, [0, 0, 1, 0], Some(500_000))?;
        self.twice(Self::close)?;
        // Enough is waiting for the worker to pay an old ticket twice.
        self.refused("a repeated collection", SEEDER, paid, "spent")?;
        self.collect(WORKER, false)?;

        let day = self.morning()?;
        self.program.office.fund(day, 2_000_000)?;
        self.order(BACKER, Intent::Redeem { node, amount })?;
        self.close()?;
        self.accepted(BACKER)?;

        // The operators stop. What waits for them can still leave.
        let last = self.morning()?;
        self.deposit(SEEDER, 200_000)?;
        self.program.office.fund(last, 1_000_000)?;
        self.answer()?;
        self.network
            .move_to(self.program.chain.status()?.deadline)?;
        println!("-- the operators missed the deadline");
        self.score(first + 3, [0, 1, 1, 2], None)?;
        self.score(last, [1, 1, 1, 1], None)?;
        self.twice(|s| {
            s.run()?;
            s.check()
        })?;
        self.leave()?;
        if self.network.public {
            return self.spent();
        }
        let vested = 802 * self.clock("clock.day");
        self.network.move_to(self.program.chain.now()? + vested)?;
        println!("-- 802 days later");
        self.leave()?;
        self.settle_up()
    }
    /// What every account paid the network.
    fn spent(&self) -> Result<()> {
        let network = &self.network;
        let roles = [
            network.funder,
            network.issuer,
            network.catalog,
            network.guardian,
        ];
        let others = [&network.operators, &network.replicas, &network.members];
        let accounts = roles.iter().chain(others.into_iter().flatten());
        for (account, given) in accounts.zip(&network.budget) {
            let left = self.program.chain.strk(account.address)?;
            let spent = (given * 1000).saturating_sub(left);
            println!("{:#x} spent {}", account.address, strk(spent));
        }
        let (first, now) = (network.deployment.place.first, self.program.chain.now()?);
        let began = self.program.chain.time_of(first)?;
        println!(
            "{:.1} hours after the deployment",
            (now - began) as f64 / 3600.0
        );
        Ok(())
    }

    /// Does something, goes back, and does it again with a stop at every lasting
    /// change. Both must end the same. A public network has no way back.
    fn twice(&mut self, act: impl Fn(&mut Self) -> Result<()>) -> Result<()> {
        if self.network.public {
            return act(self);
        }
        let saved = self.folder.with_extension("saved");
        let copy = |from: &Path, to: &Path| {
            let _ = fs::remove_dir_all(to);
            let done = Command::new("cp").arg("-pR").args([from, to]).status()?;
            ensure!(done.success(), "copy");
            anyhow::Ok(())
        };
        copy(&self.folder, &saved)?;
        let (chain, asked) = (self.network.save()?, self.asked.clone());
        act(self)?;
        let once = self.result()?;
        self.network.load(&chain)?;
        copy(&saved, &self.folder)?;
        (self.program, self.asked) = (Program::open(&self.folder)?, asked);
        println!("-- the same again, stopped at every step");
        self.interrupted = true;
        act(self)?;
        self.interrupted = false;
        let again = self.result()?;
        let names: BTreeSet<_> = once.keys().chain(again.keys()).collect();
        for name in names {
            let show = |all: &BTreeMap<String, String>| {
                let value = all.get(name).map(String::as_str);
                value
                    .unwrap_or("nothing")
                    .chars()
                    .take(300)
                    .collect::<String>()
            };
            let (a, b) = (show(&once), show(&again));
            ensure!(
                once.get(name) == again.get(name),
                "a stop changed {name}\nfrom {a}\nto {b}"
            );
        }
        fs::remove_dir_all(saved)?;
        Ok(())
    }

    /// The first of two promised orders is locked and the second is not. Its
    /// member contests the day.
    fn contested(&mut self) -> Result<()> {
        let day = self.day()?;
        let promises = self.answer()?;
        let [held, omitted] = &promises[..] else {
            bail!("two promises");
        };
        // What dishonest operators would do.
        let slots = format!("days/{day}/slots");
        let taken: Option<Vec<Value>> = self.program.journal.read(&slots)?;
        let taken = &taken.context("slots")?[..1];
        self.program.journal.write(&slots, &taken)?;
        self.network.move_to(self.at(day, "clock.lock"))?;
        self.run()?;

        let archive = Archive(self.program.replicas.clone());
        let (chain, prover) = (&self.program.chain, &self.program.prover);
        let inbox = archive.slots(day, chain.status()?.inbox)?;
        let proof = prover.prove("challenge", &challenge(chain, &inbox, held)?);
        ensure!(proof.is_err(), "a locked order was contested");
        println!("contesting the order that is locked cannot be proved");
        let done = contest(&self.backups[SEEDER], &archive, omitted, prover)?;
        self.paid("member 1 contests the day", &done)?;
        ensure!(self.program.chain.status()?.cancelled, "not cancelled");
        self.close()
    }
    fn balances(&self) -> Result<impl PartialEq> {
        let accounts = self.program.state.vault.book.accounts.clone();
        Ok((accounts, self.program.chain.custody()?.total))
    }

    /// What must not depend on stops: roots, money, slots and bulletins.
    fn result(&self) -> Result<BTreeMap<String, String>> {
        let (vault, chain) = (&self.program.state.vault, &self.program.chain);
        let mut out = BTreeMap::new();
        let mut add = |name: &str, value: String| out.insert(name.to_string(), value);
        add("ledger root", vault.ledger().to_string());
        add("note root", vault.note_root().to_string());
        add("key root", vault.key_root().to_string());
        add("custody", format!("{:?}", chain.custody()?));
        for day in fs::read_dir(self.folder.join("journal/days"))? {
            let file = day?.path().join("slots.json");
            if file.exists() {
                add(&file.display().to_string(), fs::read_to_string(&file)?);
            }
        }
        for replica in &self.program.replicas {
            for kind in ["bulletins", "slots"] {
                for file in fs::read_dir(replica.join(kind))? {
                    let file = file?.path();
                    add(&file.display().to_string(), fs::read_to_string(&file)?);
                }
            }
        }
        Ok(out)
    }

    /// Pays a member's ticket and returns the calls that did it. `attack` tries
    /// to abuse the proof first.
    fn collect(&mut self, member: usize, attack: bool) -> Result<Vec<Call>> {
        let wallet = self.wallet(member)?;
        let ticket = wallet.tickets().next().context("no ticket")?;
        let proof = self
            .program
            .prover
            .prove("collect", &wallet.collected(ticket)?.witness)?;
        let good = wallet.collected(ticket)?;
        let vault = self.network.deployment.place.vault;
        let calls = |paid: &Collected, words: &[Felt]| {
            vec![call(vault, "collect", collect_args(paid).felts(words))]
        };
        if attack {
            // Another proof of the same circuit, valid for another statement.
            let mut changed = good.clone();
            changed.amount -= 1;
            self.refused(
                "a changed amount",
                member,
                calls(&changed, &proof.words),
                "proof mismatch",
            )?;
            let mut changed = good.clone();
            changed.destination = address(member, 99);
            let refused = calls(&changed, &proof.words);
            self.refused("a changed destination", member, refused, "proof mismatch")?;
            let mut words = proof.words.clone();
            // The first words are the statement and the rest is the proof.
            let last = words.len() - 1;
            words[last] += Felt::ONE;
            self.refused("a wrong proof", member, calls(&good, &words), "")?;
        }
        let who = self.backups[member].account;
        let receipt = self
            .program
            .chain
            .submit(&who, calls(&good, &proof.words))?;
        let (amount, seconds) = (good.amount, proof.seconds);
        let paid = Proved {
            receipt,
            amount,
            seconds,
        };
        self.paid(&format!("member {member} collects"), &paid)?;
        Ok(calls(&good, &proof.words))
    }
    fn rewards(&mut self, member: usize) -> Result<()> {
        let to = address(member, 1);
        let paid = self.wallet(member)?.rewards(to, &self.program.prover)?;
        ensure!(!paid.is_empty(), "nothing has vested");
        paid.iter().try_for_each(|p| self.paid("rewards", p))
    }

    /// Everybody takes out what is free, with a backup and one good replica.
    fn leave(&mut self) -> Result<()> {
        let good = self.program.replicas[2].clone();
        let damaged = self.folder.join("damaged");
        let missing = self.folder.join("missing");
        for file in fs::read_dir(good.join("bulletins"))? {
            let name = file?.file_name();
            files::write(&damaged.join("bulletins").join(name), &"damaged")?;
        }
        let lost = Archive(vec![damaged.clone(), missing.clone()]);
        let Err(error) = Wallet::open(&self.backups[OWNER], &lost) else {
            bail!("a wallet opened without an archive");
        };
        ensure!(error.to_string().contains("unrecoverable"), "{error:#}");
        println!("without any good replica: unrecoverable, as it should be");

        let circuits = &self.network.built;
        for (member, backup) in self.backups.iter().enumerate() {
            let file = self.folder.join(format!("backup-{member}.json"));
            files::write(&file, backup)?;
            println!("member {member} leaves");
            let to = felt(address(member, 2)).to_hex_string();
            let folders = match member {
                OWNER => vec![&good],
                _ => vec![&missing, &damaged, &good],
            };
            let mut args = vec!["leave".to_string(), to, "--backup".into()];
            args.push(file.display().to_string());
            args.extend(["--circuits".into(), circuits.display().to_string()]);
            for folder in folders {
                args.extend(["--archive".into(), folder.display().to_string()]);
            }
            vault_kit::cli::run(&args)?;
        }
        self.check()
    }

    /// Every unit that came in is with a member or is a known remainder.
    fn settle_up(&mut self) -> Result<()> {
        for member in 0..4 {
            let wallet = self.wallet(member)?;
            ensure!(
                wallet.holding.is_none_or(|h| h.account.all() == 0),
                "an account is left"
            );
            ensure!(wallet.deposits.is_empty(), "a deposit is left");
            let wallet = self.wallet(member)?;
            ensure!(wallet.open_notes().next().is_none(), "a right is left");
        }
        let (chain, book) = (&self.program.chain, &self.program.state.vault.book);
        let custody = chain.custody()?;
        let rest = u128::from(book.carry) + u128::from(book.residue) + book.undecided();
        let owed = Custody {
            total: custody.total,
            paid_out: custody.paid_out,
            ..Custody::default()
        };
        ensure!(custody == owed, "{custody:?}");
        ensure!(u128::from(custody.held()) == rest, "{custody:?} and {rest}");

        let token = self.network.deployment.token;
        let mut paid = 0;
        for (member, number) in (0..4).flat_map(|m| (0..3).map(move |n| (m, n))) {
            paid += chain.balance(token, felt(address(member, number)))?;
        }
        let mut kept = chain.balance(token, self.network.funder.address)?;
        for backup in &self.backups {
            kept += chain.balance(token, backup.account.address)?;
        }
        let all = 5 * GIFT;
        ensure!(paid + kept + custody.held() == all, "a unit is missing");
        println!("members received {paid}, and {rest} stays as carry, residue and undecided pots");
        println!("every unit is accounted for");
        Ok(())
    }
}
