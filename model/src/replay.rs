//! Runs histories from standard input on the rules alone, one JSON object per
//! line, for the comparison in `assurance/histories.py`.
use crate::encoding::{Entry, Grant, Order};
use crate::field::{fr, parse, small, Fr, Result};
use crate::rules::*;
use ark_ff::AdditiveGroup;
use serde_json::{json, Value};
use std::collections::BTreeMap;

struct Replay {
    book: Book,
    /// Yesterday's catalog and today's.
    catalog: [Catalog; 2],
    notes: BTreeMap<String, (usize, Grant)>,
    balances: BTreeMap<String, u64>,
}

const UNREADABLE: &str = "unreadable step";

fn number(x: &Value) -> Result<u64> {
    x.as_u64().ok_or(UNREADABLE)
}

fn list(x: &Value) -> Result<&Vec<Value>> {
    x.as_array().ok_or(UNREADABLE)
}

fn numbers(x: &Value) -> Result<Vec<u64>> {
    list(x)?.iter().map(number).collect()
}

fn indexes(x: &Value) -> Result<Vec<usize>> {
    Ok(numbers(x)?.into_iter().map(|x| x as usize).collect())
}

fn text(x: &Value) -> Result<&str> {
    x.as_str().ok_or(UNREADABLE)
}

/// Order fields are decimal text, because they can be above 64 bits.
fn field(x: &Value) -> Result<Fr> {
    parse(text(x)?).map_err(|_| UNREADABLE)
}

fn entry(x: &Value) -> Result<Entry> {
    let x: [u64; 9] = numbers(x)?.try_into().map_err(|_| UNREADABLE)?;
    let [node, owner, round, seeder, fee, payback, duration, release, phase] = x;
    Ok(Entry {
        node,
        owner,
        round,
        seeder,
        fee,
        payback,
        duration,
        release,
        phase,
    })
}

fn decision(x: &Value) -> Result<Decision> {
    Ok(Decision {
        number: number(&x["number"])?,
        day: number(&x["day"])?,
        correction: x["correction"].as_u64(),
        points: numbers(&x["points"])?,
    })
}

impl Replay {
    fn new(shape: &Value) -> Result<Self> {
        let shape = Shape {
            members: number(&shape["members"])? as usize,
            nodes: number(&shape["nodes"])? as usize,
            min_order: number(&shape["min_order"])?,
            closing: number(&shape["closing_days"])?,
            ..Shape::profile()
        };
        let catalog = Catalog::new(&shape);
        Ok(Self {
            book: Book::new(shape, [fr(1_000_001u64), fr(1_000_002u64)], 0),
            catalog: [catalog.clone(), catalog],
            notes: BTreeMap::new(),
            balances: BTreeMap::new(),
        })
    }

    fn slot(&self, x: &Value) -> Result<Option<Slot>> {
        if x.is_null() {
            return Ok(None);
        }
        let (node, index) = (field(&x["node"])?, field(&x["index"])?);
        let entry = small(node).and_then(|n| self.catalog[1].entries.get(n as usize));
        let terms = match entry {
            _ if x["terms"] == false => Fr::ZERO,
            Some(e) => e.record().hash(),
            None => fr(1u64),
        };
        let known = x["note"].as_str().and_then(|n| self.notes.get(n));
        let claim = known.map(|(member, g)| Claim {
            grant: g.clone(),
            real: index == fr(*member as u64),
            // Any value that belongs to this note alone.
            marker: fr((g.settlement << 40) + (g.day << 20) + *member as u64),
            spent: false,
        });
        Ok(Some(Slot {
            order: Order {
                day: field(&x["day"])?,
                number: field(&x["number"])?,
                action: field(&x["action"])?,
                index,
                epoch: fr(1u64),
                node,
                round: field(&x["round"])?,
                amount: field(&x["amount"])?,
                minimum: field(&x["minimum"])?,
                recipient: field(&x["recipient"])?,
                note: fr(u64::from(!x["note"].is_null())),
                terms,
            },
            authorized: x["signed"] == true,
            cosigned: x["cosigned"] == true,
            claim,
        }))
    }

    fn keep(&mut self, grants: &Grants) -> Vec<Value> {
        let mut out = vec![];
        for (member, grant) in grants.iter().enumerate() {
            if let Some(g) = grant {
                let name = format!("{}:{}:{member}", g.settlement, g.day);
                self.notes.insert(name, (member, g.clone()));
                out.push(json!([member, g.day, g.settlement, g.amounts, g.durations]));
            }
        }
        out
    }

    fn close(&mut self, x: &Value) -> Result<Value> {
        let orders = list(&x["orders"])?;
        let deposit = |d: &Value| Ok((number(&d[0])?, d[1].as_u64().map(|m| m as usize)));
        let input = Input {
            funding: number(&x["funding"])?,
            slots: orders.iter().map(|o| self.slot(o)).collect::<Result<_>>()?,
            forced: indexes(&x["forced"])?,
            decisions: list(&x["decisions"])?
                .iter()
                .map(decision)
                .collect::<Result<_>>()?,
            enrolled: indexes(&x["enrol"])?,
            deposits: list(&x["deposits"])?
                .iter()
                .map(deposit)
                .collect::<Result<_>>()?,
        };
        let out = self.book.close(&self.catalog[1].entries, &input)?;
        self.catalog[0] = self.catalog[1].clone();
        for (order, outcome) in orders.iter().zip(&out.outcomes) {
            let claimed = |o: &&Outcome| o.reason == 0 && o.action == CLAIM;
            if let Some(o) = outcome.as_ref().filter(claimed) {
                let note = self.notes.get_mut(text(&order["note"])?).ok_or("note")?;
                note.1.paid += o.amount;
            }
        }
        let mut notes = self.keep(&out.fees);
        for grants in &out.awards {
            notes.extend(self.keep(grants));
        }
        let reason = |o: &Option<Outcome>| o.as_ref().map(|o| o.reason);
        let reasons: Vec<_> = out.outcomes.iter().map(reason).collect();
        Ok(
            json!({"reasons": reasons, "forced": out.forced, "tickets": out.tickets,
                  "returned": out.returned, "notes": notes}),
        )
    }

    fn exit_notes(&mut self, x: &Value) -> Result<Value> {
        let names: Vec<_> = list(&x["names"])?.iter().map(text).collect::<Result<_>>()?;
        let grant = |n: &&str| Ok(Right::Grant(self.notes.get(*n).ok_or("note")?.1.clone()));
        let rights: Vec<_> = names.iter().map(grant).collect::<Result<_>>()?;
        let (amount, ended) = (number(&x["amount"])?, number(&x["ended"])?);
        let mut paid = vec![];
        for (name, right) in names
            .iter()
            .zip(self.book.exit_notes(&rights, amount, ended)?)
        {
            if let Right::Grant(g) = right {
                paid.push(g.paid);
                self.notes.get_mut(*name).ok_or("note")?.1 = g;
            }
        }
        Ok(json!(paid))
    }

    fn step(&mut self, x: &Value) -> Result<Value> {
        let amount = || number(&x["amount"]);
        Ok(match text(&x["do"])? {
            "publish" => {
                let entries: Vec<_> = list(&x["entries"])?
                    .iter()
                    .map(entry)
                    .collect::<Result<_>>()?;
                let accounts = &self.book.accounts;
                let active: Vec<_> = accounts.iter().map(Option::is_some).collect();
                self.catalog[1] = self.catalog[0].next(&self.book.shape, &entries, &active)?;
                Value::Null
            }
            "close" => self.close(x)?,
            "fund_correction" => {
                let (id, day) = (number(&x["number"])?, number(&x["day"])?);
                self.book.fund_correction(id, day, amount()?)?;
                Value::Null
            }
            "freeze" => {
                self.book
                    .freeze(&self.catalog[1].entries, number(&x["funding"])?)?;
                Value::Null
            }
            "late" => {
                let grants = self.book.late(&decision(&x["d"])?)?;
                self.keep(&grants).into()
            }
            "refund" => self.book.refund()?.into(),
            "exit_account" => {
                let member = number(&x["member"])?;
                let left = self.book.exit_account(member as usize, amount()?)?;
                self.balances.insert(format!("balance:{member}"), left);
                left.into()
            }
            "exit_balance" => {
                let balance = self.balances.get_mut(text(&x["name"])?).ok_or("note")?;
                let left = self
                    .book
                    .exit_notes(&[Right::Balance(*balance)], amount()?, 0)?;
                if let [Right::Balance(b)] = left[..] {
                    *balance = b;
                }
                json!(*balance)
            }
            "exit_notes" => self.exit_notes(x)?,
            _ => return Err(UNREADABLE),
        })
    }

    fn state(&self) -> Value {
        let b = &self.book;
        let funding = b.frozen.as_ref().map_or(0, |f| f.funding);
        let waiting = funding + b.corrections.values().map(|c| c.1).sum::<u64>();
        let balances = |a: &Account| [vec![a.cash], a.lp.clone()].concat();
        let accounts: Vec<_> = b
            .accounts
            .iter()
            .map(|a| a.as_ref().map(balances))
            .collect();
        json!({"values": [b.carry, b.residue, b.total, b.paid_out, b.undecided() as u64, b.grants as u64, b.balances as u64, waiting],
               "accounts": accounts})
    }
}

/// The result and the state after each step.
pub fn history(line: &str) -> Result<Value> {
    let history: Value = serde_json::from_str(line).map_err(|_| "not JSON")?;
    let mut replay = Replay::new(&history["shape"])?;
    let mut out = vec![];
    for step in list(&history["steps"])? {
        let result = match replay.step(step) {
            Err(UNREADABLE) => return Err(UNREADABLE),
            Err(_) => "refused".into(),
            Ok(result) => result,
        };
        out.push(json!({"result": result, "state": replay.state()}));
    }
    Ok(out.into())
}
