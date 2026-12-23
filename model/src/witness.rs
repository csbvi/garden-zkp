//! Every private input of one close, under the signal names of the `close`
//! circuit, so the file can be given to it as it is.
use crate::encoding::*;
use crate::field::{big, small, Fr};
use crate::jubjub::{Point, Signature};
use crate::leaving::key_leaves;
use crate::rules::{Account, Book, Input};
use crate::vault::*;
use crate::vectors::text;
use ark_ff::AdditiveGroup;
use num_bigint::BigUint;
use serde_json::{json, Map, Value};

pub struct Source<'a> {
    pub vault: &'a Vault,
    pub before: &'a Book,
    pub rest_salts: [Fr; 2],
    pub opening: &'a Accounts,
    pub keys: &'a [Option<KeyLeaf>],
    pub today: &'a Today,
    pub slots: &'a [Option<Placed>],
    pub empties: &'a [Fr],
    pub found: &'a [Option<Found>],
    pub fillers: &'a [Fr],
    pub past: &'a [Snapshot],
    pub snapshot_salt: Fr,
    pub exchange: &'a [BigUint],
    pub input: &'a Input,
    pub attempt: Fr,
    pub unused: &'a [Fr],
    pub public: &'a Close,
    pub statement: Fr,
}

fn list<T: ToString>(xs: impl IntoIterator<Item = T>) -> Value {
    xs.into_iter().map(text).collect()
}

/// The accounts of one ledger root, with zeros for positions not active.
fn accounts(a: &Accounts) -> [(&'static str, Value); 6] {
    let nodes = a.accounts.iter().flatten().next().map_or(0, |x| x.lp.len());
    let none = Account::empty(nodes);
    let balances: Vec<_> = a
        .accounts
        .iter()
        .map(|x| x.as_ref().unwrap_or(&none))
        .collect();
    let seals: Vec<_> = a.seals.iter().map(|s| s.unwrap_or_default()).collect();
    [
        (
            "active",
            list(a.accounts.iter().map(|x| u8::from(x.is_some()))),
        ),
        ("beneficiary", list(seals.iter().map(|s| s.b))),
        ("key", list(seals.iter().map(|s| s.key))),
        ("cash", list(balances.iter().map(|x| x.cash))),
        ("lp", balances.iter().map(|x| list(x.lp.clone())).collect()),
        ("salt", list(seals.iter().map(|s| s.salt))),
    ]
}

fn entries(catalog: &[Entry]) -> Value {
    catalog
        .iter()
        .map(|e| list(e.layout()[1..].iter().map(|f| f.2)))
        .collect()
}

pub fn close(s: &Source) -> Value {
    let shape = s.before.shape;
    let (vault, public) = (s.vault, s.public);
    let mut out = Map::new();
    let mut set = |name: &str, value: Value| {
        assert!(out.insert(name.into(), value).is_none(), "{name}");
    };
    set("statement", text(s.statement));
    set("chain", text(vault.chain));
    set("vault", text(vault.address));
    set("asset", text(vault.asset));
    set("rules", text(vault.rules));
    set("missed", text(u8::from(s.today.missed)));
    set("sequence", text(public.sequence));
    set("day", text(public.day));
    set("funding", text(public.funding));
    set("previousTotal", text(public.previous_total));
    set("keyRoot", text(public.keys));
    set("inboxRoot", text(public.inbox));
    set("noteRoot", text(public.notes));
    set("spentMask", list(public.spent.iter().map(|b| u8::from(*b))));

    // An empty vault has no account to take the number of nodes from.
    let blank = Accounts {
        accounts: vec![None; shape.members],
        seals: vec![None; shape.members],
    };
    let zero_lp: Value = vec![list(vec![0; shape.nodes]); shape.members].into();
    let opened = |a: &Accounts| {
        let mut fields = accounts(a);
        if a.accounts.iter().all(Option::is_none) {
            fields[4].1 = zero_lp.clone();
        }
        fields
    };
    for (name, value) in opened(s.opening) {
        set(name, value);
    }
    set("carry", text(s.before.carry));
    set("residue", text(s.before.residue));
    set("restSalt", list(s.rest_salts));
    set("snapshotSalt", text(s.snapshot_salt));
    let no_catalog: Value = vec![list(vec![0; 8]); shape.nodes].into();
    let mut catalogs = vec![entries(&s.today.catalog)];
    catalogs.extend(s.past.iter().map(|p| entries(&p.catalog)));
    catalogs.resize(1 + shape.decisions, no_catalog);
    set("catalog", catalogs.into());

    let order = |f: fn(&Order) -> Fr| {
        list(
            s.slots
                .iter()
                .map(|p| p.as_ref().map_or(Fr::ZERO, |p| f(&p.order))),
        )
    };
    set("number", order(|o| o.number));
    set("dated", order(|o| o.day));
    set("action", order(|o| o.action));
    set("index", order(|o| o.index));
    set("epoch", order(|o| o.epoch));
    set("node", order(|o| o.node));
    set("round", order(|o| o.round));
    set("amount", order(|o| o.amount));
    set("minimum", order(|o| o.minimum));
    set("recipient", order(|o| o.recipient));
    set("note", order(|o| o.note));
    set("seen", order(|o| o.terms));
    let each = |f: &dyn Fn(usize) -> Value| -> Value { (0..shape.slots).map(f).collect() };
    let opening = |i: usize| s.slots[i].as_ref().map(|p| &p.opening);
    let grant = |i: usize| opening(i).and_then(|o| o.grant.as_ref());
    set("empty", each(&|i| text(u8::from(s.slots[i].is_none()))));
    let zero = Signature {
        r: Point(Fr::ZERO, Fr::ZERO),
        s: Fr::ZERO,
    };
    let words = |x: Option<Signature>| {
        let x = x.unwrap_or(zero);
        list([x.r.0, x.r.1, x.s])
    };
    set(
        "signature",
        each(&|i| {
            json!([
                words(opening(i).and_then(|o| o.sender)),
                words(opening(i).and_then(|o| o.second))
            ])
        }),
    );
    let part = |f: fn(&Grant) -> Fr| each(&|i| text(grant(i).map_or(Fr::ZERO, f)));
    set("noteOwner", part(|g| g.b));
    set("noteDay", part(|g| g.day.into()));
    set("noteSettlement", part(|g| g.settlement.into()));
    set("notePaid", part(|g| g.paid.into()));
    set("noteSalt", part(|g| g.salt));
    let many = |f: fn(&Grant) -> &Vec<u64>| {
        each(&|i| list(grant(i).map_or(vec![0; shape.nodes + 1], |g| f(g).clone())))
    };
    set("noteDurations", many(|g| &g.durations));
    set("noteAmounts", many(|g| &g.amounts));
    set(
        "position",
        each(&|i| text(opening(i).map_or(0, |o| o.position))),
    );
    set(
        "secret",
        each(&|i| text(opening(i).map_or(Fr::ZERO, |o| o.nk))),
    );
    set(
        "random",
        each(&|i| text(opening(i).map_or(s.empties[i], |o| o.random))),
    );

    // The sender's key record, then the recipient's. A value that names no
    // position opens position 0.
    let leaves = key_leaves(s.keys);
    let looked = |i: usize| {
        let o = s.slots[i]
            .as_ref()
            .map(|p| [p.order.index, p.order.recipient]);
        o.unwrap_or([Fr::ZERO; 2]).map(|x| {
            let at = small(x).filter(|x| *x < shape.members as u64);
            at.unwrap_or(0) as usize
        })
    };
    let key = |f: &dyn Fn(&KeyLeaf) -> Value, none: Value| {
        each(&|i| {
            looked(i)
                .iter()
                .map(|at| s.keys[*at].as_ref().map_or(none.clone(), f))
                .collect()
        })
    };
    set("keyExists", key(&|_| text(1), text(0)));
    set("keyBeneficiary", key(&|k| text(k.b), text(0)));
    set("keyEpoch", key(&|k| text(k.epoch), text(0)));
    set(
        "keys",
        key(
            &|k| list([k.spend.0, k.spend.1, k.view.0, k.view.1]),
            list([0; 4]),
        ),
    );
    set("keyRecovery", key(&|k| text(k.recovery), text(0)));
    set(
        "keySiblings",
        each(&|i| {
            looked(i)
                .iter()
                .map(|at| list(path(&leaves, depth(shape.members), *at)))
                .collect()
        }),
    );

    let found = |f: &dyn Fn(&Found) -> Value, none: Value| {
        each(&|i| s.found[i].as_ref().map_or(none.clone(), f))
    };
    set("noteExit", found(&|n| text(u8::from(n.exit)), text(0)));
    set("noteNone", found(&|n| text(u8::from(n.none)), text(0)));
    set("noteFound", found(&|n| text(n.commitment), text(0)));
    let depths = (vault.batch_depth(), shape.note_depth);
    set(
        "noteInner",
        found(&|n| list(&n.inner), list(vec![0; depths.0])),
    );
    set(
        "noteOuter",
        found(&|n| list(&n.outer), list(vec![0; depths.1])),
    );
    set("filler", list(s.fillers));

    set("forcedIndex", list(public.forced.iter().map(|f| f.0)));
    set("forcedDestination", list(public.forced.iter().map(|f| f.1)));
    let decided = &public.decisions;
    set("decisionNumber", list(decided.iter().map(|d| d.number)));
    set("decisionDay", list(decided.iter().map(|d| d.day)));
    set("decisionType", list(decided.iter().map(|d| d.kind)));
    set("correction", list(decided.iter().map(|d| d.correction)));
    set("decisionSnapshot", list(decided.iter().map(|d| d.snapshot)));
    set("decisionScore", list(decided.iter().map(|d| d.scores)));
    let names = [
        "pastActive",
        "pastBeneficiary",
        "pastKey",
        "pastCash",
        "pastLp",
        "pastSalt",
    ];
    let past = |i: usize| s.past.get(i);
    let openings: Vec<_> = (0..shape.decisions)
        .map(|i| opened(past(i).map_or(&blank, |p| &p.opening)))
        .collect();
    for (f, name) in names.into_iter().enumerate() {
        set(name, openings.iter().map(|o| o[f].1.clone()).collect());
    }
    let posted = |f: &dyn Fn(&Posted) -> Value, none: Value| -> Value {
        (0..shape.decisions)
            .map(|i| s.today.decisions.get(i).map_or(none.clone(), f))
            .collect()
    };
    let days = 0..shape.decisions;
    set(
        "pastPot",
        list(days.clone().map(|i| past(i).map_or(0, |p| p.pot))),
    );
    set(
        "pastSnapshotSalt",
        list(days.map(|i| past(i).map_or(Fr::ZERO, |p| p.salt))),
    );
    set("basis", posted(&|d| text(d.basis), text(0)));
    set("scoreSalt", posted(&|d| text(d.salt), text(0)));
    let no_points = list(vec![0; shape.members]);
    set("points", posted(&|d| list(&d.decision.points), no_points));

    set("refreshIndex", list(public.refresh.iter().map(|r| r.index)));
    set(
        "refreshBeneficiary",
        list(public.refresh.iter().map(|r| r.b)),
    );
    set(
        "refreshView",
        public.refresh.iter().map(|r| list(r.view)).collect(),
    );
    set("exchangeSecret", list(s.exchange));

    set("depositAmount", list(public.deposits.iter().map(|d| d.0)));
    set("depositTarget", list(public.deposits.iter().map(|d| d.1)));
    // A return is only allowed for a deposit nobody can be credited with.
    let credited: Vec<_> = (0..shape.deposits)
        .map(|i| {
            let member = s.input.deposits.get(i).and_then(|d| d.1);
            member.filter(|_| !public.returned[i])
        })
        .collect();
    let salt = |i: usize| s.today.deposits.get(i).and_then(|d| d.opening);
    set(
        "depositCredited",
        list(credited.iter().map(|c| u8::from(c.is_some()))),
    );
    set(
        "depositIndex",
        list(credited.iter().map(|c| c.unwrap_or(0))),
    );
    set(
        "depositSalt",
        list((0..shape.deposits).map(|i| salt(i).map_or(Fr::ZERO, |o| o.1))),
    );
    set("attempt", text(s.attempt));
    set("unused", list(s.unused));
    debug_assert!(s.exchange.iter().all(|k| k.bits() <= 251));
    debug_assert!(big(vault.address).bits() <= 251);
    Value::Object(out)
}

/// The input of the `award` circuit.
#[allow(clippy::too_many_arguments)]
pub fn award(
    public: &Award,
    statement: &Record,
    ctx: Fr,
    past: &Snapshot,
    last: &Checkpoint,
    posted: &Posted,
    attempt: Fr,
    unused: &[Fr],
) -> Value {
    let mut out = json!({
        "statement": text(statement.hash()), "context": text(ctx),
        "correcting": text(public.kind - 7), "number": text(public.number),
        "day": text(public.day), "scoreRoot": text(public.scores),
        "snapshotRoot": text(public.snapshot), "ledgerRoot": text(public.ledger),
        "funding": text(public.funding), "correction": text(public.correction),
        "catalog": entries(&past.catalog), "pot": text(past.pot),
        "snapshotSalt": text(past.salt), "carry": text(last.carry),
        "residue": text(last.residue), "restSalt": text(last.salt),
        "basis": text(posted.basis), "scoreSalt": text(posted.salt),
        "points": list(&posted.decision.points), "attempt": text(attempt), "unused": list(unused),
    });
    for (name, value) in accounts(&past.opening) {
        out[name] = value;
    }
    for (name, value) in accounts(&last.accounts) {
        let (first, rest) = name.split_at(1);
        out[format!("final{}{rest}", first.to_uppercase())] = value;
    }
    out
}
