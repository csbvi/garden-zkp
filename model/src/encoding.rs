//! Tags, packing, trees, the cipher and every hashed record of version 1.
use crate::field::{ascii, big, fr, Fr, Result};
use crate::jubjub::{Point, Signature};
use crate::poseidon::{chain, pair, permute, wide};
use crate::text;
use ark_ff::{AdditiveGroup, Field};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub fn profile() -> &'static Value {
    static PROFILE: OnceLock<Value> = OnceLock::new();
    PROFILE.get_or_init(|| {
        serde_json::from_str(include_str!("../../protocol/v1/profile.json")).expect("profile")
    })
}

/// A hashed object with named fields. The profile lists each tag under its format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub tag: &'static str,
    pub fields: Vec<(String, Fr)>,
}

impl Record {
    pub fn new(tag: &'static str) -> Self {
        Self {
            tag,
            fields: vec![],
        }
    }
    pub fn with(mut self, name: &str, value: impl Into<Fr>) -> Self {
        self.fields.push((name.into(), value.into()));
        self
    }
    pub fn list<T: Into<Fr>>(mut self, name: &str, values: impl IntoIterator<Item = T>) -> Self {
        for (i, v) in values.into_iter().enumerate() {
            self.fields.push((format!("{name}[{i}]"), v.into()));
        }
        self
    }
    pub fn point(self, name: &str, p: Point) -> Self {
        self.with(&format!("{name}.x"), p.0)
            .with(&format!("{name}.y"), p.1)
    }
    pub fn values(&self) -> Vec<Fr> {
        self.fields.iter().map(|f| f.1).collect()
    }
    pub fn format(&self) -> &'static str {
        let listed = |f: &str| {
            let tags = profile()["tags"][f].as_array().expect("tags");
            tags.iter().any(|t| t == self.tag)
        };
        match (listed("H"), listed("W")) {
            (true, false) => "H",
            (false, true) => "W",
            _ => panic!("tag {} needs exactly one format", self.tag),
        }
    }
    pub fn hash(&self) -> Fr {
        let hash = if self.format() == "H" { chain } else { wide };
        hash(ascii(self.tag), &self.values())
    }
    pub fn json(&self) -> Value {
        let fields: Vec<_> = self
            .fields
            .iter()
            .map(|(n, v)| json!([n, v.to_string()]))
            .collect();
        json!({"format": self.format(), "tag": self.tag, "fields": fields, "hash": self.hash().to_string()})
    }
}

/// Fields in the lowest bits first. Refuses a field that is too large and a
/// layout above 253 bits.
pub fn pack(fields: &[(u32, u64)]) -> Result<Fr> {
    let mut shift = 0;
    let mut word = BigUint::ZERO;
    for &(bits, value) in fields {
        if bits < 64 && value >> bits != 0 {
            return Err("field too wide");
        }
        word |= BigUint::from(value) << shift;
        shift += bits;
    }
    if shift > 253 {
        return Err("word too wide");
    }
    Ok(Fr::from(word))
}

pub fn packed(fields: &[(u32, u64)]) -> Fr {
    pack(fields).expect("typed fields fit their layout")
}

/// 64-bit fields, three per word.
pub fn triples(values: &[u64]) -> Vec<Fr> {
    let word = |c: &[u64]| packed(&c.iter().map(|v| (64, *v)).collect::<Vec<_>>());
    values.chunks(3).map(word).collect()
}

/// The three fields of a word from `triples`.
pub fn fields(word: Fr) -> [u64; 3] {
    let digits = big(word).to_u64_digits();
    std::array::from_fn(|i| digits.get(i).copied().unwrap_or(0))
}

fn mask(bits: &[bool]) -> u64 {
    bits.iter()
        .enumerate()
        .map(|(i, b)| u64::from(*b) << i)
        .sum()
}

pub fn depth(places: usize) -> usize {
    places.next_power_of_two().trailing_zeros() as usize
}

/// Every level of a tree, leaves first, without the empty right side.
pub fn levels(leaves: &[Fr], depth: usize) -> Vec<Vec<Fr>> {
    assert!(leaves.len() <= 1 << depth, "tree is full");
    let mut empty = Fr::ZERO;
    let mut out = vec![if leaves.is_empty() {
        vec![empty]
    } else {
        leaves.to_vec()
    }];
    for _ in 0..depth {
        let level = out.last().expect("level");
        let next = level
            .chunks(2)
            .map(|c| pair(c[0], *c.get(1).unwrap_or(&empty)))
            .collect::<Vec<_>>();
        empty = pair(empty, empty);
        out.push(next);
    }
    out
}

pub fn root(leaves: &[Fr], depth: usize) -> Fr {
    levels(leaves, depth)[depth][0]
}

/// Siblings from the leaf upwards.
pub fn path(leaves: &[Fr], depth: usize, index: usize) -> Vec<Fr> {
    let levels = levels(leaves, depth);
    let mut empty = Fr::ZERO;
    (0..depth)
        .map(|d| {
            let sibling = *levels[d].get(index >> d ^ 1).unwrap_or(&empty);
            empty = pair(empty, empty);
            sibling
        })
        .collect()
}

pub fn climb(leaf: Fr, index: usize, path: &[Fr]) -> Fr {
    path.iter().enumerate().fold(leaf, |node, (d, sibling)| {
        if index >> d & 1 == 0 {
            pair(node, *sibling)
        } else {
            pair(*sibling, node)
        }
    })
}

fn sponge(key: [Fr; 2], nonce: Fr, length: usize) -> [Fr; 4] {
    let length = fr(length as u64) * fr(2u64).pow([128]);
    [Fr::ZERO, key[0], key[1], nonce + length]
}

/// The Poseidon duplex cipher of `@zk-kit/poseidon-cipher`.
pub fn encrypt(message: &[Fr], key: [Fr; 2], nonce: Fr) -> Vec<Fr> {
    let mut state = sponge(key, nonce, message.len());
    let mut out = vec![];
    for chunk in message.chunks(3) {
        permute(&mut state);
        state[1..].iter_mut().zip(chunk).for_each(|(s, m)| *s += m);
        out.extend(&state[1..]);
    }
    permute(&mut state);
    out.push(state[1]);
    out
}

pub fn decrypt(cipher: &[Fr], length: usize, key: [Fr; 2], nonce: Fr) -> Result<Vec<Fr>> {
    if cipher.len() != length.div_ceil(3) * 3 + 1 {
        return Err("length");
    }
    let mut state = sponge(key, nonce, length);
    let mut out = vec![];
    for chunk in cipher[..cipher.len() - 1].chunks(3) {
        permute(&mut state);
        out.extend(chunk.iter().zip(&state[1..]).map(|(c, s)| *c - s));
        state[1..].copy_from_slice(chunk);
    }
    permute(&mut state);
    if state[1] != cipher[cipher.len() - 1] || out[length..].iter().any(|x| *x != Fr::ZERO) {
        return Err("authentication");
    }
    out.truncate(length);
    Ok(out)
}

pub fn record_nonce(number: u64, kind: u64) -> Fr {
    packed(&[(64, number), (8, kind)])
}

/// The settings that `rules` covers, in the profile's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings(Vec<u64>);

impl Settings {
    pub fn names() -> impl ExactSizeIterator<Item = &'static str> {
        let order = profile()["rules_order"].as_array().expect("rules_order");
        order.iter().map(|name| name.as_str().expect("name"))
    }
    /// The published profile with one of its clocks.
    pub fn profile(clock: &str) -> Self {
        let value = |name: &str| {
            let (group, key) = name.split_once('.').expect("group");
            let value = match group {
                "clock" => &profile()["clocks"][clock][key],
                _ => &profile()[group][key],
            };
            let n = value.as_u64().or_else(|| value.as_str()?.parse().ok());
            n.unwrap_or_else(|| panic!("{name}"))
        };
        Self(Self::names().map(value).collect())
    }
    /// The rules of the profile with few places, for quick circuit tests.
    pub fn compact() -> Self {
        let sizes = [
            ("members", 8),
            ("nodes", 3),
            ("slots", 4),
            ("deposits", 4),
            ("refresh", 8),
            ("forced", 2),
            ("key_depth", 3),
            ("slot_depth", 2),
            ("note_depth", 6),
        ];
        let set = |s: Self, (name, n): &(&str, u64)| s.with(&format!("capacity.{name}"), *n);
        sizes.iter().fold(Self::profile("daily"), set)
    }
    pub fn new(values: Vec<u64>) -> Result<Self> {
        if values.len() != Self::names().len() {
            return Err("number of settings");
        }
        Ok(Self(values))
    }
    pub fn values(&self) -> &[u64] {
        &self.0
    }
    pub fn place(name: &str) -> usize {
        Self::names().position(|n| n == name).expect("setting")
    }
    pub fn get(&self, name: &str) -> u64 {
        self.0[Self::place(name)]
    }
    pub fn with(mut self, name: &str, value: u64) -> Self {
        self.0[Self::place(name)] = value;
        self
    }
    pub fn record(&self) -> Record {
        let both = Self::names().zip(&self.0);
        both.fold(Record::new("RULES"), |r, (name, n)| r.with(name, *n))
    }
}

pub fn context(chain: Fr, vault: Fr, asset: Fr, rules: Fr) -> Record {
    Record::new("CTX")
        .with("version", 1u64)
        .with("chain", chain)
        .with("vault", vault)
        .with("asset", asset)
        .with("rules", rules)
}

pub fn subject(nk: Fr) -> Record {
    Record::new("SUBJECT").with("nk", nk)
}

pub fn recovery(secret: Fr) -> Record {
    Record::new("RECOVERY").with("secret", secret)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLeaf {
    pub index: u64,
    #[serde(with = "text")]
    pub b: Fr,
    pub epoch: u64,
    pub spend: Point,
    pub view: Point,
    #[serde(with = "text")]
    pub recovery: Fr,
}

impl KeyLeaf {
    pub fn record(&self) -> Record {
        Record::new("KEY")
            .with("index", self.index)
            .with("B", self.b)
            .with("epoch", self.epoch)
            .point("spend", self.spend)
            .point("view", self.view)
            .with("recovery", self.recovery)
    }
}

pub fn record_key(shared: Point) -> Record {
    Record::new("RECORD").point("shared", shared)
}

pub fn ledger(accounts: Fr, rest: Fr) -> Record {
    Record::new("LEDGER")
        .with("accounts root", accounts)
        .with("rest", rest)
}

pub fn rest(carry: u64, residue: u64, salt: Fr) -> Record {
    Record::new("REST")
        .with("carry", carry)
        .with("residue", residue)
        .with("salt", salt)
}

pub fn account(index: u64, b: Fr, key: Fr, cash: u64, lp: &[u64], salt: Fr) -> Record {
    Record::new("ACCOUNT")
        .with("index", index)
        .with("B", b)
        .with("record key", key)
        .with("cash", cash)
        .list("lp", lp.iter().copied())
        .with("salt", salt)
}

pub fn salt(key: Fr, attempt: Fr, position: u64) -> Record {
    Record::new("SALT")
        .with("record key", key)
        .with("attempt", attempt)
        .with("position", position)
}

pub fn remainder_salt(nk: Fr, marker: Fr) -> Record {
    Record::new("SALT-REST")
        .with("nk", nk)
        .with("spent marker", marker)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    #[serde(with = "text")]
    pub b: Fr,
    pub day: u64,
    pub settlement: u64,
    pub paid: u64,
    #[serde(with = "text")]
    pub salt: Fr,
    pub durations: Vec<u64>,
    pub amounts: Vec<u64>,
}

impl Grant {
    pub fn record(&self, ctx: Fr) -> Record {
        Record::new("GRANT")
            .with("ctx", ctx)
            .with("B", self.b)
            .with("day", self.day)
            .with("settlement", self.settlement)
            .with("paid", self.paid)
            .with("salt", self.salt)
            .list("durations", self.durations.iter().copied())
            .list("amounts", self.amounts.iter().copied())
    }
}

pub fn ticket(ctx: Fr, b: Fr, amount: u64, to: Fr, sequence: u64, slot: u64, salt: Fr) -> Record {
    Record::new("TICKET")
        .with("ctx", ctx)
        .with("B", b)
        .with("amount", amount)
        .with("destination", to)
        .with("sequence", sequence)
        .with("slot", slot)
        .with("salt", salt)
}

pub fn balance(ctx: Fr, b: Fr, amount: u64, release: u64, salt: Fr) -> Record {
    Record::new("BALANCE")
        .with("ctx", ctx)
        .with("B", b)
        .with("amount", amount)
        .with("release day", release)
        .with("salt", salt)
}

pub fn dummy(random: Fr) -> Record {
    Record::new("DUMMY").with("random", random)
}

pub fn batch(root: Fr) -> Record {
    Record::new("BATCH").with("batch root", root)
}

pub fn exit_batch(root: Fr) -> Record {
    Record::new("EXIT-BATCH").with("remainder root", root)
}

pub fn mark(nk: Fr, commitment: Fr) -> Record {
    Record::new("MARK")
        .with("nk", nk)
        .with("commitment", commitment)
}

pub fn mark_account(nk: Fr, sequence: u64) -> Record {
    Record::new("MARK-ACCOUNT")
        .with("nk", nk)
        .with("final sequence", sequence)
}

pub fn filler(ctx: Fr, sequence: u64, slot: u64, random: Fr) -> Record {
    Record::new("FILLER")
        .with("ctx", ctx)
        .with("sequence", sequence)
        .with("slot", slot)
        .with("random", random)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub node: u64,
    /// `index + 1`, or 0.
    pub owner: u64,
    pub round: u64,
    /// `index + 1`, or 0.
    pub seeder: u64,
    pub fee: u64,
    pub payback: u64,
    pub duration: u64,
    pub release: u64,
    pub phase: u64,
}

impl Entry {
    pub fn layout(&self) -> [(&'static str, u32, u64); 9] {
        [
            ("node", 8, self.node),
            ("owner", 8, self.owner),
            ("round", 32, self.round),
            ("seeder", 8, self.seeder),
            ("fee", 16, self.fee),
            ("payback", 16, self.payback),
            ("duration", 16, self.duration),
            ("release", 32, self.release),
            ("phase", 8, self.phase),
        ]
    }
    pub fn record(&self) -> Record {
        let word = packed(&self.layout().map(|(_, bits, v)| (bits, v)));
        Record::new("ENTRY").with("entry", word)
    }
}

pub fn catalog_root(entries: &[Entry]) -> Fr {
    let leaves: Vec<_> = entries.iter().map(|e| e.record().hash()).collect();
    root(&leaves, depth(entries.len()))
}

pub fn credit(b: Fr, salt: Fr) -> Record {
    Record::new("CREDIT").with("B", b).with("salt", salt)
}

pub fn scores(ctx: Fr, day: u64, basis: Fr, salt: Fr, points: &[u64]) -> Record {
    Record::new("SCORES")
        .with("ctx", ctx)
        .with("day", day)
        .with("basis", basis)
        .with("salt", salt)
        .list("points", points.iter().copied())
}

/// Fields as signed. A hostile order may hold any value below the modulus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    #[serde(with = "text")]
    pub day: Fr,
    #[serde(with = "text")]
    pub number: Fr,
    #[serde(with = "text")]
    pub action: Fr,
    #[serde(with = "text")]
    pub index: Fr,
    #[serde(with = "text")]
    pub epoch: Fr,
    #[serde(with = "text")]
    pub node: Fr,
    #[serde(with = "text")]
    pub round: Fr,
    #[serde(with = "text")]
    pub amount: Fr,
    #[serde(with = "text")]
    pub minimum: Fr,
    #[serde(with = "text")]
    pub recipient: Fr,
    #[serde(with = "text")]
    pub note: Fr,
    #[serde(with = "text")]
    pub terms: Fr,
}

impl Order {
    pub fn record(&self, ctx: Fr) -> Record {
        Record::new("ORDER")
            .with("ctx", ctx)
            .with("day", self.day)
            .with("number", self.number)
            .with("action", self.action)
            .with("index", self.index)
            .with("epoch", self.epoch)
            .with("node", self.node)
            .with("round", self.round)
            .with("amount", self.amount)
            .with("minimum", self.minimum)
            .with("recipient", self.recipient)
            .with("note", self.note)
            .with("terms hash", self.terms)
    }
}

/// Everything a slot commits to besides the order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    pub sender: Option<Signature>,
    pub second: Option<Signature>,
    pub grant: Option<Grant>,
    pub position: u64,
    #[serde(with = "text")]
    pub nk: Fr,
    #[serde(with = "text")]
    pub random: Fr,
}

pub fn slot(order: Fr, o: &Opening, nodes: usize) -> Record {
    let sign = |r: Record, name: &str, s: Option<Signature>| {
        let s = s.unwrap_or(Signature {
            r: Point(Fr::ZERO, Fr::ZERO),
            s: Fr::ZERO,
        });
        r.point(&format!("{name}.R"), s.r)
            .with(&format!("{name}.S"), s.s)
    };
    let mut r = Record::new("SLOT").with("order", order);
    r = sign(r, "signature", o.sender);
    r = sign(r, "second signature", o.second);
    let grant = o.grant.clone().unwrap_or(Grant {
        b: Fr::ZERO,
        day: 0,
        settlement: 0,
        paid: 0,
        salt: Fr::ZERO,
        durations: vec![0; nodes + 1],
        amounts: vec![0; nodes + 1],
    });
    for (name, value) in grant.record(Fr::ZERO).fields.into_iter().skip(1) {
        r = r.with(&format!("grant {name}"), value);
    }
    r.with("position", o.position)
        .with("nk", o.nk)
        .with("random", o.random)
}

pub fn empty_slot(random: Fr) -> Record {
    Record::new("EMPTY").with("random", random)
}

pub fn promise(ctx: Fr, day: u64, slot: u64, leaf: Fr) -> Record {
    Record::new("PROMISE")
        .with("ctx", ctx)
        .with("day", day)
        .with("slot", slot)
        .with("leaf", leaf)
}

pub fn snapshot(ctx: Fr, day: u64, accounts: Fr, catalog: Fr, pot: u64, salt: Fr) -> Record {
    Record::new("SNAPSHOT")
        .with("ctx", ctx)
        .with("day", day)
        .with("opening accounts root", accounts)
        .with("catalog root", catalog)
        .with("pot", pot)
        .with("salt", salt)
}

pub fn envelope(cipher: &[Fr]) -> Record {
    Record::new("ENVELOPE").list("word", cipher.iter().copied())
}

pub fn bulletin(attempt: Fr, rest: Fr, k: Fr, records: Fr, accounts: Fr, batch: Fr) -> Record {
    Record::new("BULLETIN")
        .with("attempt", attempt)
        .with("rest", rest)
        .with("K root", k)
        .with("record root", records)
        .with("accounts root", accounts)
        .with("batch root", batch)
}

pub fn statement(ctx: Fr, kind: u64, words: Vec<(String, Fr)>) -> Record {
    let mut r = Record::new("STATEMENT").with("ctx", ctx).with("kind", kind);
    r.fields.extend(words);
    r
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refresh {
    /// `index + 1`, or 0.
    pub index: u64,
    pub b: Fr,
    pub view: [Fr; 2],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decided {
    /// `number + 1`, or 0.
    pub number: u64,
    pub day: u64,
    pub kind: u64,
    pub correction: u64,
    pub snapshot: Fr,
    pub scores: Fr,
}

/// Public values of a close. Lists already have their full length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    pub sequence: u64,
    pub day: u64,
    pub tickets: u64,
    pub returned: Vec<bool>,
    pub spent: Vec<bool>,
    pub previous_total: u64,
    pub funding: u64,
    pub next_total: u64,
    pub previous_ledger: Fr,
    pub catalog: Fr,
    pub keys: Fr,
    pub inbox: Fr,
    pub notes: Fr,
    pub next_ledger: Fr,
    pub batch: Fr,
    pub snapshot: Fr,
    pub bulletin: Fr,
    pub deposits: Vec<(u64, Fr)>,
    pub refresh: Vec<Refresh>,
    pub forced: Vec<(u64, Fr)>,
    pub decisions: Vec<Decided>,
    pub markers: Vec<Fr>,
}

impl Close {
    pub fn lists(&self) -> [Record; 5] {
        let bytes = |xs: Vec<u64>| packed(&xs.iter().map(|x| (8, *x)).collect::<Vec<_>>());
        let amounts: Vec<_> = self.deposits.iter().map(|d| d.0).collect();
        let mut refresh = Record::new("REFRESH").with(
            "indexes",
            bytes(self.refresh.iter().map(|r| r.index).collect()),
        );
        for (i, r) in self.refresh.iter().enumerate() {
            refresh = refresh.with(&format!("B[{i}]"), r.b);
            refresh = refresh.point(&format!("view[{i}]"), Point(r.view[0], r.view[1]));
        }
        let mut decisions = Record::new("DECISIONS");
        for (i, d) in self.decisions.iter().enumerate() {
            let head = packed(&[(32, d.number), (32, d.day), (8, d.kind), (64, d.correction)]);
            decisions = decisions
                .with(&format!("head[{i}]"), head)
                .with(&format!("snapshot root[{i}]"), d.snapshot)
                .with(&format!("score root[{i}]"), d.scores);
        }
        [
            Record::new("DEPOSITS")
                .list("amounts", triples(&amounts))
                .list("target", self.deposits.iter().map(|d| d.1)),
            refresh,
            Record::new("FORCED")
                .with("indexes", bytes(self.forced.iter().map(|f| f.0).collect()))
                .list("destination", self.forced.iter().map(|f| f.1)),
            decisions,
            Record::new("MARKERS").list("marker", self.markers.iter().copied()),
        ]
    }
    pub fn words(&self) -> Vec<(String, Fr)> {
        let mut words = vec![
            (
                "[sequence:64, day:32, tickets issued:64, returned mask:16, spent mask:8]",
                packed(&[
                    (64, self.sequence),
                    (32, self.day),
                    (64, self.tickets),
                    (16, mask(&self.returned)),
                    (8, mask(&self.spent)),
                ]),
            ),
            (
                "[previous total:64, day funding:64, next total:64]",
                packed(&[
                    (64, self.previous_total),
                    (64, self.funding),
                    (64, self.next_total),
                ]),
            ),
            ("previous ledger root", self.previous_ledger),
            ("catalog root", self.catalog),
            ("key root", self.keys),
            ("inbox root", self.inbox),
            ("note root", self.notes),
            ("next ledger root", self.next_ledger),
            ("batch root", self.batch),
            ("snapshot root", self.snapshot),
            ("bulletin root", self.bulletin),
        ];
        let names = ["deposits", "refresh", "forced", "decisions", "markers"];
        words.extend(names.into_iter().zip(self.lists().map(|l| l.hash())));
        words.into_iter().map(|(n, w)| (n.into(), w)).collect()
    }
    /// Kind 1 for a seal, 2 for a missed day.
    pub fn statement(&self, ctx: Fr, kind: u64) -> Record {
        statement(ctx, kind, self.words())
    }
}

/// Public values of an exit. Lists already have their full length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub source: u64,
    pub ledger: Fr,
    pub sequence: u64,
    pub notes: Fr,
    pub keys: Fr,
    pub clock: u64,
    pub markers: Vec<Fr>,
    pub amount: u64,
    pub destination: Fr,
    pub remainder: Fr,
    /// What stays of each right, in order.
    pub commitments: Vec<Fr>,
    /// `index + 1` for a forced exit, else 0.
    pub index: u64,
}

impl Exit {
    /// The message the spending key signs.
    pub fn message(&self, ctx: Fr) -> Record {
        Record::new("EXIT")
            .with("ctx", ctx)
            .with("source", self.source)
            .with("final sequence", self.sequence)
            .with("clock", self.clock)
            .list("marker", self.markers.iter().copied())
            .with("amount", self.amount)
            .with("destination", self.destination)
            .with("remainder root", self.remainder)
            .with("index + 1", self.index)
    }
    pub fn statement(&self, ctx: Fr) -> Record {
        Record::new("STATEMENT")
            .with("ctx", ctx)
            .with("kind", 4u64)
            .with("source", self.source)
            .with("final ledger root", self.ledger)
            .with("final sequence", self.sequence)
            .with("note root", self.notes)
            .with("key root", self.keys)
            .with("clock", self.clock)
            .list("marker", self.markers.iter().copied())
            .with("amount", self.amount)
            .with("destination", self.destination)
            .with("remainder root", self.remainder)
            .list("remainder", self.commitments.iter().copied())
            .with("index + 1", self.index)
    }
}

pub fn collect(ctx: Fr, notes: Fr, marker: Fr, amount: u64, to: Fr) -> Record {
    Record::new("STATEMENT")
        .with("ctx", ctx)
        .with("kind", 3u64)
        .with("note root", notes)
        .with("marker", marker)
        .with("amount", amount)
        .with("destination", to)
}

pub fn challenge(ctx: Fr, day: u64, inbox: Fr, keys: [Point; 3]) -> Record {
    let r = Record::new("STATEMENT")
        .with("ctx", ctx)
        .with("kind", 5u64)
        .with("day", day)
        .with("inbox root", inbox);
    keys.iter()
        .enumerate()
        .fold(r, |r, (i, k)| r.point(&format!("promise key[{i}]"), *k))
}

pub fn keys(ctx: Fr, index: u64, old: Fr, new: Fr, b: Fr, epoch: u64) -> Record {
    Record::new("STATEMENT")
        .with("ctx", ctx)
        .with("kind", 6u64)
        .with("index", index)
        .with("old leaf", old)
        .with("new leaf", new)
        .with("B", b)
        .with("new epoch", epoch)
}

/// Public values of a late award (kind 7) or a late correction (kind 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Award {
    pub kind: u64,
    pub number: u64,
    pub day: u64,
    pub scores: Fr,
    pub snapshot: Fr,
    pub ledger: Fr,
    pub catalog: Fr,
    pub funding: u64,
    pub correction: u64,
    pub batch: Fr,
    pub bulletin: Fr,
}

impl Award {
    pub fn statement(&self, ctx: Fr) -> Record {
        Record::new("STATEMENT")
            .with("ctx", ctx)
            .with("kind", self.kind)
            .with("decision number", self.number)
            .with("day", self.day)
            .with("score root", self.scores)
            .with("snapshot root", self.snapshot)
            .with("final ledger root", self.ledger)
            .with("catalog root", self.catalog)
            .with("day funding", self.funding)
            .with("correction amount", self.correction)
            .with("batch root", self.batch)
            .with("bulletin root", self.bulletin)
    }
}

/// Above zero, below 2²⁵¹, and neither the vault nor the asset.
pub fn usable(destination: Fr, vault: Fr, asset: Fr) -> bool {
    destination != Fr::ZERO
        && big(destination).bits() <= 251
        && destination != vault
        && destination != asset
}
