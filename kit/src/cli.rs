//! The member tool's commands.
use crate::actions::{contest, enrol, Intent, Proved};
use crate::archive::Archive;
use crate::chain::{Key, Receipt};
use crate::files;
use crate::intake::{Desk, Promised, Reply, Request};
use crate::member::{random, Backup, Place};
use crate::prover::Prover;
use crate::wallet::Wallet;
use anyhow::{bail, ensure, Context, Result};
use starknet_rust::core::types::Felt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vault_model::field::Fr;
use vault_model::rules::Account;
use vault_model::vault::{Note, Placed};

pub const USAGE: &str = "\
kit COMMAND --backup FILE [--archive FOLDER]... [--circuits FOLDER] [--intake FOLDER]

new PLACE ACCOUNT          make a backup file. The account's key is read from standard input
show                       balance, rewards, tickets and unlock dates
enrol                      join the vault
change-keys                replace the member's keys
deposit AMOUNT             pay in from the account
order FILE ORDER           show what an order costs and gives, and write it signed to FILE
    seed NODE AMOUNT | enter NODE AMOUNT | redeem NODE AMOUNT | transfer NODE AMOUNT MEMBER
    claim POSITION AMOUNT | withdraw AMOUNT ADDRESS
sign FILE                  agree to another member's seed or transfer
send FILE                  hand an order to the operators and keep their promises in FILE.promised
contest FILE.promised      cancel a locked day that leaves out a promised order
collect                    pay every ticket to its address
rewards ADDRESS            pay out all vested rewards directly
forced-exit ADDRESS        ask for the whole account through the public queue
leave ADDRESS              after a freeze, take out everything that is free

`--archive` is a replica's folder. One undamaged folder is enough. Amounts are in the smallest unit.";

/// What the flags say.
struct Tool {
    backup: Option<PathBuf>,
    archive: Archive,
    circuits: Option<PathBuf>,
    intake: Option<PathBuf>,
}

fn felt(text: &str) -> Result<Felt> {
    text.parse()
        .with_context(|| format!("not an address: {text}"))
}
fn address(text: &str) -> Result<Fr> {
    Ok(crate::felts::fr(felt(text)?))
}
fn number<T: std::str::FromStr>(text: &str) -> Result<T> {
    let value = text.parse().ok();
    value.with_context(|| format!("not a number: {text}"))
}

fn intent(words: &[&str]) -> Result<Intent> {
    Ok(match *words {
        ["seed", node, amount] => Intent::Seed {
            node: number(node)?,
            amount: number(amount)?,
        },
        ["enter", node, amount] => Intent::Enter {
            node: number(node)?,
            amount: number(amount)?,
        },
        ["redeem", node, amount] => Intent::Redeem {
            node: number(node)?,
            amount: number(amount)?,
        },
        ["transfer", node, amount, to] => Intent::Transfer {
            node: number(node)?,
            amount: number(amount)?,
            to: number(to)?,
        },
        ["claim", position, amount] => Intent::Claim {
            position: number(position)?,
            amount: number(amount)?,
        },
        ["withdraw", amount, to] => Intent::Withdraw {
            amount: number(amount)?,
            to: address(to)?,
        },
        _ => bail!("unknown order\n\n{USAGE}"),
    })
}

impl Tool {
    fn backup(&self) -> Result<Backup> {
        let path = self.backup.as_ref().context("--backup is missing")?;
        files::read(path)?.with_context(|| format!("no file {}", path.display()))
    }
    fn wallet(&self) -> Result<Wallet> {
        Wallet::open(&self.backup()?, &self.archive)
    }
    fn prover(&self, wallet: &Wallet) -> Result<Prover> {
        Ok(Prover::new(self.circuits()?, &wallet.profile.settings))
    }
    fn circuits(&self) -> Result<PathBuf> {
        self.circuits.clone().context("--circuits is missing")
    }
    fn desk(&self) -> Result<Desk> {
        Ok(Desk(self.intake.clone().context("--intake is missing")?))
    }

    fn run(&self, words: &[&str]) -> Result<()> {
        match *words {
            ["new", place, account] => {
                let path = self.backup.as_ref().context("--backup is missing")?;
                ensure!(!path.exists(), "{} exists", path.display());
                let place: Option<Place> = files::read(Path::new(place))?;
                let mut key = String::new();
                std::io::stdin().read_line(&mut key)?;
                let backup = Backup {
                    place: place.context("no such file")?,
                    seed: random()?,
                    account: Key {
                        address: felt(account)?,
                        key: felt(key.trim())?,
                    },
                };
                files::write(path, &backup)?;
                println!(
                    "Keep {} safe. It is all that opens your money.",
                    path.display()
                );
            }
            ["show"] => show(&mut self.wallet()?),
            ["enrol"] => {
                let backup = self.backup()?;
                let settings = backup.place.chain()?.profile()?.settings;
                let (request, _) = enrol(&backup, &Prover::new(self.circuits()?, &settings))?;
                self.hand_in(&request)?;
                println!("enrolled");
            }
            ["change-keys"] => {
                let wallet = self.wallet()?;
                paid("keys changed", &wallet.change_keys(&self.prover(&wallet)?)?);
            }
            ["deposit", amount] => {
                let Receipt { tx, .. } = self.wallet()?.deposit(number(amount)?, &self.desk()?)?;
                println!("deposited in {tx:#x}. The next close credits it.");
            }
            ["order", file, ref order @ ..] => {
                let (mut wallet, intent) = (self.wallet()?, intent(order)?);
                println!("{}", wallet.quote(&intent)?);
                files::write(Path::new(file), &wallet.order(&intent)?)?;
                println!("signed in {file}. It counts for day {}.", wallet.status.day);
            }
            ["sign", file] => {
                let mut placed = order(file)?;
                self.wallet()?.agree(&mut placed)?;
                files::write(Path::new(file), &placed)?;
            }
            ["send", file] => {
                let placed = order(file)?;
                let reply = self.hand_in(&Request::Order(Box::new(placed.clone())))?;
                let chain = self.backup()?.place.chain()?;
                let keys = chain.promise_keys()?;
                let promised = Promised::new(placed, reply, &chain.public()?, &keys)?;
                let kept = format!("{file}.promised");
                files::write(Path::new(&kept), &promised)?;
                println!(
                    "in slot {} of day {}. Keep {kept} until that day is closed.",
                    promised.slot, promised.day
                );
            }
            ["contest", file] => {
                let promised: Option<Promised> = files::read(Path::new(file))?;
                let promised = promised.with_context(|| format!("no file {file}"))?;
                let backup = self.backup()?;
                let settings = backup.place.chain()?.profile()?.settings;
                let prover = Prover::new(self.circuits()?, &settings);
                let done = contest(&backup, &self.archive, &promised, &prover)?;
                paid("the day is cancelled", &done);
            }
            ["collect"] => {
                let wallet = self.wallet()?;
                let prover = self.prover(&wallet)?;
                for ticket in wallet.tickets() {
                    paid("ticket", &wallet.collect(ticket, &prover)?);
                }
            }
            ["rewards", to] => {
                let wallet = self.wallet()?;
                for p in wallet.rewards(address(to)?, &self.prover(&wallet)?)? {
                    paid("rewards", &p);
                }
            }
            ["forced-exit", to] => {
                let wallet = self.wallet()?;
                let asked = wallet.forced_exit(address(to)?, &self.prover(&wallet)?)?;
                paid("exit requested", &asked);
            }
            ["leave", to] => {
                let wallet = self.wallet()?;
                let left = wallet.leave(address(to)?, &self.prover(&wallet)?)?;
                left.paid.iter().for_each(|(what, p)| paid(what, p));
                for (amount, day) in &left.locked {
                    println!("{amount} still vests, all of it by {}", date(&wallet, *day));
                }
            }
            _ => bail!("{USAGE}"),
        }
        Ok(())
    }

    /// Sends a request and waits for the operators.
    fn hand_in(&self, request: &Request) -> Result<Reply> {
        let desk = self.desk()?;
        let id = desk.send(request)?;
        for _ in 0..600 {
            match desk.answer(&id)? {
                Some(Reply::Refused(reason)) => bail!("refused: {reason}"),
                Some(reply) => return Ok(reply),
                None => std::thread::sleep(Duration::from_secs(1)),
            }
        }
        bail!("no answer yet. Sending it again is safe.")
    }
}

fn order(file: &str) -> Result<Placed> {
    files::read(Path::new(file))?.with_context(|| format!("no file {file}"))
}
fn paid(what: &str, p: &Proved) {
    let Proved {
        receipt,
        amount,
        seconds,
    } = p;
    println!(
        "{what}: {amount} in {:#x}, {} gas, {seconds:.1} s of proof",
        receipt.tx, receipt.gas.l2
    );
}
/// The start of a day as a date in UTC.
fn date(wallet: &Wallet, day: u64) -> String {
    let days = day * wallet.profile.settings.get("clock.day") / 86_400;
    // Days since 1 March of year 0, so that a leap day ends its year.
    let days = days + 719_468;
    let (era, d) = (days / 146_097, days % 146_097);
    let year = (d - d / 1_460 + d / 36_524 - d / 146_096) / 365;
    let d = d - (365 * year + year / 4 - year / 100);
    let m = (5 * d + 2) / 153;
    let (day, month) = (
        d - (153 * m + 2) / 5 + 1,
        if m < 10 { m + 3 } else { m - 9 },
    );
    let year = year + era * 400 + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}")
}

fn show(wallet: &mut Wallet) {
    let Some(member) = &wallet.member else {
        return println!("not enrolled");
    };
    println!("member {}, keys of epoch {}", member.index, member.epoch);
    println!(
        "vault: {:?}, open day {}",
        wallet.status.mode, wallet.status.day
    );
    if let Some(holding) = &wallet.holding {
        let Account { cash, lp } = &holding.account;
        println!("cash {cash}");
        for (node, lp) in lp.iter().enumerate().filter(|(_, lp)| **lp > 0) {
            println!("principal {lp} in node {node}");
        }
    }
    for paid in &wallet.deposits {
        let state = if paid.returned {
            "returned"
        } else {
            "waiting for a close"
        };
        println!("deposit {} of {}: {state}", paid.number, paid.amount);
    }
    for own in wallet.open_notes() {
        let (now, day) = wallet.available(own);
        let (worth, position) = (own.note.worth(), own.position);
        match own.note {
            Note::Ticket { .. } => println!("ticket of {worth}, ready to collect"),
            _ => println!(
                "reward {position} of {worth}: {now} is free, all of it by {}",
                date(wallet, day)
            ),
        }
    }
}

pub fn run(args: &[String]) -> Result<()> {
    let mut tool = Tool {
        backup: None,
        archive: Archive(vec![]),
        circuits: None,
        intake: None,
    };
    let (mut words, mut rest) = (vec![], args.iter());
    while let Some(word) = rest.next() {
        let mut value = || {
            rest.next()
                .map(PathBuf::from)
                .with_context(|| format!("{word} needs a value"))
        };
        match word.as_str() {
            "--backup" => tool.backup = Some(value()?),
            "--archive" => tool.archive.0.push(value()?),
            "--circuits" => tool.circuits = Some(value()?),
            "--intake" => tool.intake = Some(value()?),
            other => words.push(other),
        }
    }
    tool.run(&words)
}
