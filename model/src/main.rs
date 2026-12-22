use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use vault_model::{Action, Ledger, Order, Result, Source, DAY};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixtures {
    reference: Scenario,
    rehearsal: Scenario,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    holders: [String; 2],
    entry: String,
    budget: String,
    fees: [String; 2],
    scores: [String; 2],
    payback: String,
}

fn decimal<T: FromStr>(s: &str) -> Result<T> {
    if s.is_empty()
        || !s.bytes().all(|c| c.is_ascii_digit())
        || (s.starts_with('0') && s.len() != 1)
    {
        return Err("decimal");
    }
    s.parse().map_err(|_| "overflow")
}

fn record(l: &Ledger, event: &str) -> Result<Value> {
    let c = l.custody()?;
    Ok(
        json!({"event":event,"U":c.deposits.to_string(),"F":c.funding.to_string(),"L":c.ledger.to_string(),
 "T":c.tickets.to_string(),"Q":c.quarantine.to_string(),"actual":c.actual.to_string(),
 "cash":c.cash.to_string(),"principal":c.principal.to_string(),"pending":c.pending.to_string(),"carry":c.carry.to_string(),
 "unpaid":c.unpaid.to_string(),"residue":c.residue.to_string()}),
    )
}

fn order(id: u32, who: u32, action: Action, amount: u64) -> Order {
    Order {
        id,
        who,
        epoch: 0,
        round: 1,
        action,
        amount,
        expires: id - 1,
        minimum: 0,
    }
}

fn freeze_trace(
    mut l: Ledger,
    entry: u64,
    scores: &[(u32, u32)],
    award: u64,
) -> Result<Vec<Value>> {
    let mut trace = vec![];
    let redeemed = entry / 5;
    let ticket = redeemed.checked_mul(3).ok_or("overflow")? / 5;
    l.close(3, Some(3), &[order(4, 3, Action::Redeem, redeemed)])?[0]?;
    trace.push(record(&l, "redeem")?);
    l.ticket(5, 3, 0, 3, ticket)?;
    let mut other = l.clone();
    other.collect(3, 5, 0, 3)?;
    other.freeze()?;
    l.freeze()?;
    trace.push(record(&l, "ticket_frozen")?);
    l.collect(3, 5, 0, 3)?;
    if l != other || l.collect(3, 5, 0, 3) != Err("ticket") {
        return Err("double_spend");
    }
    trace.push(record(&l, "collect")?);
    l.exit(6, 3, 0, None, redeemed - ticket)?;
    trace.push(record(&l, "exit")?);
    l.settle(3, scores)?;
    if l.award(3, 1, Source::Payback, 3, None)
        .ok_or("missing")?
        .amount
        != award
    {
        return Err("late");
    }
    Ok(trace)
}

fn run(input: Scenario) -> Result<Value> {
    let a = decimal::<u64>(&input.holders[0])?;
    let b = decimal::<u64>(&input.holders[1])?;
    let entry = decimal::<u64>(&input.entry)?;
    let budget = decimal::<u64>(&input.budget)?;
    let fee_a = decimal::<u16>(&input.fees[0])?;
    let fee_b = decimal::<u16>(&input.fees[1])?;
    let scores = [
        (1, decimal::<u32>(&input.scores[0])?),
        (2, decimal::<u32>(&input.scores[1])?),
    ];
    let payback = decimal::<u16>(&input.payback)?;
    let mut hash = Sha256::new();
    hash.update(b"vault/model/input/v1");
    for field in [
        a,
        b,
        entry,
        budget,
        fee_a.into(),
        fee_b.into(),
        scores[0].1.into(),
        scores[1].1.into(),
        payback.into(),
    ] {
        hash.update(u128::from(field).to_be_bytes());
    }
    let mut l = Ledger::new(payback)?;
    l.offer(1, 1, 4, fee_a, 1)?;
    l.offer(2, 2, 5, fee_b, 1)?;
    let mut journal = vec![record(&l, "offers")?];
    let seed = a.checked_add(b).ok_or("overflow")?;
    l.deposit(1, 1, seed)?;
    journal.push(record(&l, "seed_deposit")?);
    l.import(1)?;
    journal.push(record(&l, "seed_import")?);
    l.close(0, None, &[order(1, 1, Action::Seed, seed)])?[0]?;
    journal.push(record(&l, "seed")?);
    l.close(1, None, &[order(2, 1, Action::Transfer(Some(2)), b)])?[0]?;
    journal.push(record(&l, "transfer")?);
    l.deposit(2, 3, entry)?;
    journal.push(record(&l, "entry_deposit")?);
    l.import(2)?;
    journal.push(record(&l, "entry_import")?);
    l.close(2, None, &[order(3, 3, Action::Enter, entry)])?[0]?;
    journal.push(record(&l, "entry")?);
    let lp = [1, 2, 3].map(|who| l.position(1, who).to_string());
    let fees = [1, 2]
        .into_iter()
        .map(|who| {
            l.award(2, 1, Source::Fee, who, None)
                .map(|g| g.amount.to_string())
                .ok_or("fee_grant")
        })
        .collect::<Result<Vec<_>>>()?;
    l.fund(3, 3, budget)?;
    journal.push(record(&l, "funding")?);
    let fork = l.clone();
    l.close(3, Some(3), &[])?;
    journal.push(record(&l, "reserve")?);
    l.settle(3, &scores)?;
    journal.push(record(&l, "award")?);
    let grants = [
        (1, Source::Owner, 4),
        (1, Source::Payback, 1),
        (1, Source::Payback, 2),
        (1, Source::Payback, 3),
        (2, Source::Owner, 5),
    ]
    .into_iter()
    .map(|(round, source, who)| l.award(3, round, source, who, None).ok_or("grant"))
    .collect::<Result<Vec<_>>>()?;
    let awards = grants
        .iter()
        .map(|g| g.amount.to_string())
        .collect::<Vec<_>>();
    let grant = grants[3];
    let freeze = freeze_trace(fork, entry, &scores, grant.amount)?;
    let mut vested = vec![];
    let mut increments = vec![];
    let mut paid = 0;
    let days = [0, 1, 121, 122, 122, 203, 406];
    let mut day = 4;
    for elapsed in days {
        while day < 4 + elapsed {
            l.close(day, None, &[])?;
            day += 1;
        }
        let now = grant.close + u64::from(elapsed) * DAY;
        let due = grant.vested(now)? - paid;
        if due > 0 {
            l.claim(10 + elapsed, 0, grant.id, due, now)?;
        }
        paid += due;
        vested.push(paid.to_string());
        increments.push(due.to_string());
        journal.push(record(&l, &format!("vest_{elapsed}"))?);
    }
    Ok(
        json!({"input_sha256":format!("{:x}",hash.finalize()),"fees":fees,"lp":lp,"awards":awards,
 "days":days.map(|x|x.to_string()),"vested":vested,"increments":increments,"journal":journal,"freeze":freeze}),
    )
}

fn main() -> Result<()> {
    let data = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(path).map_err(|_| "file")?,
        None => include_str!("../fixtures/inputs.json").to_owned(),
    };
    let f: Fixtures = serde_json::from_str(&data).map_err(|_| "schema")?;
    let result = json!({"version":"1","reference":run(f.reference)?,"rehearsal":run(f.rehearsal)?});
    println!("{result}");
    Ok(())
}
