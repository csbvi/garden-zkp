//! Generates `protocol/v1/vectors.json`. All values are synthetic.
use crate::encoding::*;
use crate::field::{ascii, big, fr, Fr};
use crate::jubjub::{self, Point, Signature};
use crate::poseidon::{chain, pair, poseidon, wide};
use crate::story;
use crate::vault::Draw;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use num_bigint::BigUint;
use serde_json::{json, Map, Value};

pub fn text(x: impl ToString) -> Value {
    Value::String(x.to_string())
}

pub fn texts<T: ToString>(xs: impl IntoIterator<Item = T>) -> Value {
    xs.into_iter().map(text).collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Zero,
    Sample,
    Maximum,
}

/// Supplies one value per field, so every record gets the same three cases.
struct Source(Case, Draw);

impl Source {
    fn f(&mut self) -> Fr {
        match self.0 {
            Case::Zero => Fr::ZERO,
            Case::Sample => self.1.field(),
            Case::Maximum => -Fr::ONE,
        }
    }
    fn u(&mut self, bits: u32) -> u64 {
        let max = u64::MAX >> (64 - bits);
        match self.0 {
            Case::Zero => 0,
            Case::Sample => self.1.field().into_bigint().0[0] & max,
            Case::Maximum => max,
        }
    }
    fn p(&mut self) -> Point {
        if self.0 == Case::Sample {
            return jubjub::public(&jubjub::scalar(self.1.field()));
        }
        Point(self.f(), self.f())
    }
    fn many<T>(&mut self, n: usize, mut one: impl FnMut(&mut Self) -> T) -> Vec<T> {
        (0..n).map(|_| one(self)).collect()
    }
}

fn size(name: &str) -> usize {
    profile()["capacity"][name].as_u64().expect("capacity") as usize
}

fn records(case: Case) -> Vec<(&'static str, Record)> {
    let s = &mut Source(case, Draw::new("records"));
    let (n, m) = (size("nodes"), size("members"));
    let ctx = s.f();
    let grant = Grant {
        b: s.f(),
        day: s.u(32),
        settlement: s.u(32),
        paid: s.u(64),
        salt: s.f(),
        durations: s.many(n + 1, |s| s.u(16)),
        amounts: s.many(n + 1, |s| s.u(64)),
    };
    let entry = Entry {
        node: s.u(8),
        owner: s.u(8),
        round: s.u(32),
        seeder: s.u(8),
        fee: s.u(16),
        payback: s.u(16),
        duration: s.u(16),
        release: s.u(32),
        phase: s.u(8),
    };
    let order = Order {
        day: fr(s.u(32)),
        number: fr(s.u(64)),
        action: fr(s.u(8)),
        index: fr(s.u(7)),
        epoch: fr(s.u(32)),
        node: fr(s.u(8)),
        round: fr(s.u(32)),
        amount: fr(s.u(64)),
        minimum: fr(s.u(64)),
        recipient: s.f(),
        note: s.f(),
        terms: s.f(),
    };
    let signature = |s: &mut Source| Some(Signature { r: s.p(), s: s.f() });
    let opening = Opening {
        sender: signature(s),
        second: signature(s),
        grant: Some(grant.clone()),
        position: s.u(41),
        nk: s.f(),
        random: s.f(),
    };
    let leaf = KeyLeaf {
        index: s.u(7),
        b: s.f(),
        epoch: s.u(32),
        spend: s.p(),
        view: s.p(),
        recovery: s.f(),
    };
    let lp = s.many(n, |s| s.u(64));
    let points = s.many(m, |s| s.u(32));
    let words = record_words(n, size("decisions"), size("slots"));
    let cipher = s.many(words.div_ceil(3) * 3 + 1, Source::f);
    let close = Close {
        sequence: s.u(64),
        day: s.u(32),
        tickets: s.u(64),
        returned: s.many(size("deposits"), |s| s.u(1) == 1),
        spent: s.many(size("slots"), |s| s.u(1) == 1),
        previous_total: s.u(64),
        funding: s.u(64),
        next_total: s.u(64),
        previous_ledger: s.f(),
        catalog: s.f(),
        keys: s.f(),
        inbox: s.f(),
        notes: s.f(),
        next_ledger: s.f(),
        batch: s.f(),
        snapshot: s.f(),
        bulletin: s.f(),
        deposits: s.many(size("deposits"), |s| (s.u(64), s.f())),
        refresh: s.many(size("refresh"), |s| Refresh {
            index: s.u(8),
            b: s.f(),
            view: [s.f(), s.f()],
        }),
        forced: s.many(size("forced"), |s| (s.u(8), s.f())),
        decisions: s.many(size("decisions"), |s| Decided {
            number: s.u(32),
            day: s.u(32),
            kind: s.u(8),
            correction: s.u(64),
            snapshot: s.f(),
            scores: s.f(),
        }),
        markers: s.many(size("slots"), Source::f),
    };
    let exit = Exit {
        source: s.u(2),
        ledger: s.f(),
        sequence: s.u(64),
        notes: s.f(),
        keys: s.f(),
        clock: s.u(64),
        markers: s.many(size("exit_notes"), Source::f),
        amount: s.u(64),
        destination: s.f(),
        remainder: s.f(),
        commitments: s.many(size("exit_notes"), Source::f),
        index: s.u(8),
    };
    let award = Award {
        kind: 7,
        number: s.u(32),
        day: s.u(32),
        scores: s.f(),
        snapshot: s.f(),
        ledger: s.f(),
        catalog: s.f(),
        funding: s.u(64),
        correction: s.u(64),
        batch: s.f(),
        bulletin: s.f(),
    };
    let mut out = vec![
        ("ctx", context(s.f(), s.f(), s.f(), s.f())),
        ("subject", subject(s.f())),
        ("recovery", recovery(s.f())),
        ("key leaf", leaf.record()),
        ("record key", record_key(s.p())),
        ("rest", rest(s.u(64), s.u(64), s.f())),
        ("ledger", ledger(s.f(), s.f())),
        (
            "account",
            account(s.u(7), s.f(), s.f(), s.u(64), &lp, s.f()),
        ),
        ("salt", salt(s.f(), s.f(), s.u(16))),
        ("remainder salt", remainder_salt(s.f(), s.f())),
        ("grant", grant.record(ctx)),
        (
            "ticket",
            ticket(ctx, s.f(), s.u(64), s.f(), s.u(64), s.u(16), s.f()),
        ),
        ("balance", balance(ctx, s.f(), s.u(64), s.u(32), s.f())),
        ("dummy", dummy(s.f())),
        ("batch", batch(s.f())),
        ("exit batch", exit_batch(s.f())),
        ("note marker", mark(s.f(), s.f())),
        ("account marker", mark_account(s.f(), s.u(64))),
        ("filler", filler(ctx, s.u(64), s.u(3), s.f())),
        ("catalog entry", entry.record()),
        ("credit", credit(s.f(), s.f())),
        ("scores", scores(ctx, s.u(32), s.f(), s.f(), &points)),
        ("order", order.record(ctx)),
        ("slot", slot(order.record(ctx).hash(), &opening, n)),
        ("empty slot", empty_slot(s.f())),
        ("promise", promise(ctx, s.u(32), s.u(3), s.f())),
        (
            "snapshot",
            snapshot(ctx, s.u(32), s.f(), s.f(), s.u(64), s.f()),
        ),
        ("envelope", envelope(&cipher)),
        (
            "bulletin",
            bulletin(s.f(), s.f(), s.f(), s.f(), s.f(), s.f()),
        ),
    ];
    let lists = close.lists();
    let names = [
        "deposits list",
        "refresh list",
        "forced list",
        "decisions list",
        "markers list",
    ];
    out.extend(names.into_iter().zip(lists));
    out.extend([
        ("statement 1 seal", close.statement(ctx, 1)),
        ("statement 2 missed", close.statement(ctx, 2)),
        (
            "statement 3 collect",
            collect(ctx, s.f(), s.f(), s.u(64), s.f()),
        ),
        ("exit message", exit.message(ctx)),
        ("statement 4 exit", exit.statement(ctx)),
        (
            "statement 5 challenge",
            challenge(ctx, s.u(32), s.f(), [s.p(), s.p(), s.p()]),
        ),
        (
            "statement 6 keys",
            keys(ctx, s.u(7), s.f(), s.f(), s.f(), s.u(32)),
        ),
        ("statement 7 late award", award.statement(ctx)),
        (
            "statement 8 late correction",
            Award { kind: 8, ..award }.statement(ctx),
        ),
    ]);
    out
}

/// Plaintext words of a member record.
pub fn record_words(nodes: usize, decisions: usize, slots: usize) -> usize {
    (1 + 2 * nodes + decisions * (nodes + 1)).div_ceil(3) + 2 * slots + 2
}

fn hashes() -> Value {
    let max = -Fr::ONE;
    let run = |n: usize| (1..=n as u64).map(fr).collect::<Vec<_>>();
    let mut plain: Vec<_> = (1..=16).map(run).collect();
    plain.extend([vec![Fr::ZERO; 2], vec![max; 2], vec![max; 16]]);
    let plain: Vec<_> = plain
        .iter()
        .map(|x| json!({"inputs": texts(x), "hash": text(poseidon(x))}))
        .collect();
    let format = |name: &str, tag: &str, hash: fn(Fr, &[Fr]) -> Fr| {
        let mut cases: Vec<_> = [1, 2, 3, 14, 15, 16, 17, 29, 30, 31, 45, 46]
            .map(run)
            .into();
        cases.extend([vec![Fr::ZERO], vec![Fr::ZERO; 3], vec![max; 17]]);
        cases
            .iter()
            .map(|x| {
                json!({"format": name, "tag": tag, "fields": texts(x),
                       "hash": text(hash(ascii(tag), x))})
            })
            .collect::<Vec<_>>()
    };
    json!({"P": plain, "H": format("H", "CTX", chain), "W": format("W", "ORDER", wide)})
}

fn tags() -> Value {
    let sample = records(Case::Sample);
    let mut out = Map::new();
    for format in ["H", "W"] {
        for tag in profile()["tags"][format].as_array().expect("tags") {
            let tag = tag.as_str().expect("tag");
            let mut value = json!({"format": format, "value": text(ascii(tag))});
            let mut lengths: Vec<_> = sample
                .iter()
                .filter(|(_, r)| r.tag == tag)
                .map(|(_, r)| r.fields.len() as u64)
                .collect();
            if tag == "RULES" {
                lengths.push(Settings::names().len() as u64);
            }
            lengths.dedup();
            value["lengths"] = json!(lengths);
            if format == "H" {
                // `P(tag, n)`, which the vault stores as constants.
                value["seeds"] = lengths
                    .iter()
                    .map(|n| text(pair(ascii(tag), fr(*n))))
                    .collect();
            }
            out.insert(tag.into(), value);
        }
    }
    Value::Object(out)
}

fn packing() -> Value {
    let entry = |n: [u64; 9]| Entry {
        node: n[0],
        owner: n[1],
        round: n[2],
        seeder: n[3],
        fee: n[4],
        payback: n[5],
        duration: n[6],
        release: n[7],
        phase: n[8],
    };
    let one = |name: &str, layout: &[(&str, u32, u64)]| {
        let bits: Vec<_> = layout.iter().map(|(_, b, v)| (*b, *v)).collect();
        let fields: Vec<_> = layout
            .iter()
            .map(|(n, b, v)| json!([n, b, text(v)]))
            .collect();
        match pack(&bits) {
            Ok(word) => json!({"name": name, "fields": fields, "word": text(word)}),
            Err(why) => json!({"name": name, "fields": fields, "refused": why}),
        }
    };
    let top = u64::MAX;
    json!([
        one(
            "entry",
            &entry([2, 4, 7, 1, 1500, 2000, 406, 0, 1]).layout()
        ),
        one(
            "entry before the first round",
            &entry([5, 0, 0, 0, 0, 2000, 800, 0, 0]).layout()
        ),
        one("zero", &[("a", 64, 0), ("b", 64, 0), ("c", 64, 0)]),
        one("maximum", &[("a", 64, top), ("b", 64, top), ("c", 64, top)]),
        one(
            "253 bits",
            &[
                ("a", 64, top),
                ("b", 64, top),
                ("c", 64, top),
                ("d", 61, top >> 3)
            ]
        ),
        one("record nonce", &[("sequence", 64, 9), ("kind", 8, 1)]),
        one(
            "254 bits",
            &[("a", 64, 1), ("b", 64, 1), ("c", 64, 1), ("d", 62, 1)]
        ),
        one("field too wide", &[("a", 8, 256), ("b", 8, 0)]),
    ])
}

fn trees() -> Value {
    let one = |depth: usize, leaves: Vec<Fr>, index: usize| {
        let path = path(&leaves, depth, index);
        json!({"depth": depth, "leaves": texts(&leaves), "root": text(root(&leaves, depth)),
               "index": index, "path": texts(path)})
    };
    let run = |n: u64| (1..=n).map(fr).collect::<Vec<_>>();
    let empty: Vec<_> = (0..=32).map(|d| root(&[], d)).collect();
    json!({
        "empty": texts(empty),
        "cases": [one(3, run(8), 5), one(3, run(3), 2), one(5, run(19), 18),
                  one(9, run(419), 418), one(32, run(2), 1)],
    })
}

fn curve() -> Value {
    let mut draw = Draw::new("curve");
    let point = |p: Point| texts([p.0, p.1]);
    let secret = jubjub::scalar(draw.field());
    let key = jubjub::public(&secret);
    let ephemeral = jubjub::scalar(draw.field());
    let shared = key.times(&ephemeral);
    let message = draw.field();
    let sig = jubjub::sign(&secret, message);
    let order = jubjub::order();
    let high = Fr::from(big(sig.s) + &order);
    // A point of order two, and the sum of it and a valid key.
    let two = Point(Fr::ZERO, -Fr::ONE);
    let case = |name: &str, key: Point, message: Fr, sig: Signature| {
        json!({"name": name, "key": point(key), "message": text(message), "R": point(sig.r),
               "S": text(sig.s), "valid": jubjub::verify(key, message, sig)})
    };
    let multiples: Vec<_> = [1u32, 2, 3, 8]
        .map(|k| json!({"scalar": text(k), "point": point(jubjub::generator().times(&k.into()))}))
        .into();
    let points: Vec<_> = [
        ("valid", key),
        ("identity", Point::IDENTITY),
        ("order two", two),
        ("outside the subgroup", key.plus(two)),
        ("not on the curve", Point(fr(1u64), fr(2u64))),
    ]
    .map(|(name, p)| json!({"name": name, "point": point(p), "accepted": p.valid()}))
    .into();
    json!({
        "a": 168700, "d": 168696,
        "generator": point(jubjub::generator()),
        "subgroup order": text(&order),
        "multiples": multiples,
        "secret": text(&secret), "public": point(key),
        "ephemeral secret": text(&ephemeral),
        "ephemeral public": point(jubjub::public(&ephemeral)),
        "shared": point(shared),
        "record key": text(record_key(shared).hash()),
        "signatures": [
            case("valid", key, message, sig),
            case("another message", key, message + Fr::ONE, sig),
            case("another key", key.plus(jubjub::generator()), message, sig),
            case("S not below the subgroup order", key, message, Signature { s: high, ..sig }),
        ],
        "key points": points,
    })
}

fn cipher() -> Value {
    let mut draw = Draw::new("cipher");
    let key = [draw.field(), draw.field()];
    let words = record_words(size("nodes"), size("decisions"), size("slots"));
    let cases: Vec<_> = [1, 3, 4, words]
        .map(|n| {
            let message: Vec<_> = (0..n).map(|_| draw.field()).collect();
            let nonce = record_nonce(n as u64, 1);
            json!({"key": texts(key), "nonce": text(nonce), "plaintext": texts(&message),
                   "ciphertext": texts(encrypt(&message, key, nonce))})
        })
        .into();
    json!({"record words": words, "cases": cases})
}

fn refused_values() -> Value {
    let modulus: BigUint = Fr::MODULUS.into();
    let one =
        |n: BigUint| json!({"value": text(&n), "accepted": crate::field::from_big(&n).is_ok()});
    json!({
        "modulus": text(&modulus),
        "cases": [one(BigUint::ZERO), one(&modulus - 1u32), one(modulus.clone()), one(&modulus + 1u32),
                  one(BigUint::from(1u32) << 254), one((BigUint::from(1u32) << 256) - 1u32)],
    })
}

pub fn encodings() -> Value {
    let named = |rs: Vec<(&str, Record)>| {
        Value::Object(rs.into_iter().map(|(n, r)| (n.into(), r.json())).collect())
    };
    json!({
        "field": refused_values(),
        "hashes": hashes(),
        "tags": tags(),
        "packing": packing(),
        "trees": trees(),
        "curve": curve(),
        "cipher": cipher(),
        "rules": {"daily": Settings::profile("daily").record().json(), "short": Settings::profile("short").record().json()},
        "records": {
            "sample": named(records(Case::Sample)),
            "zero": named(records(Case::Zero)),
            "maximum": named(records(Case::Maximum)),
        },
    })
}

pub fn all() -> Value {
    let settings = Settings::profile("daily");
    let world = story::story(&settings);
    let reports =
        |steps: Vec<story::Step>| -> Vec<Value> { steps.into_iter().map(|s| s.report).collect() };
    json!({
        "profile": profile()["profile"],
        "about": "Synthetic vectors generated by the model. Numbers are decimal strings.",
        "encodings": encodings(),
        "vault": {
            "chain": text(world.vault.chain), "vault": text(world.vault.address),
            "asset": text(world.vault.asset), "clock": "daily",
            "rules": text(world.vault.rules), "ctx": text(world.vault.ctx),
        },
        "challenge": story::omission(&world),
        "story": reports(world.steps),
        "rejections": reports(story::rejections(&settings)),
    })
}
