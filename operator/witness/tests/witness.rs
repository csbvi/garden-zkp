//! Three operators in one process against ordinary circom.
//!
//! `circuits/expected.json` holds inputs and what circom 2.2.2 and snarkjs
//! compute from them, value by value.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use ark_bn254::Fr;
use ark_ff::{Field, One, Zero};
use co_circom_types::{Rep3InputType, Rep3SharedInput, Rep3SharedWitness, split_input};
use eyre::{Result, ensure, eyre};
use mpc_core::protocols::rep3::{combine_field_elements, share_field_elements};
use mpc_net::Network;
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{Map, Value as Json, json};
use witness::{
    circuit,
    plan::{Op, Operations, Plan, Value},
    proof::Key,
    run::{self, CONNECTIONS},
    wire::{Link, Local},
};

fn circuits() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/circuits")
}

fn include(file: &str) -> String {
    format!("include \"{}\";", circuits().join(file).display())
}

/// Plan the component `main` of some circom source.
fn plan(name: &str, source: &str, public: &[String], main: &str, checks: bool) -> Result<Plan> {
    let mut list = String::new();
    if !public.is_empty() {
        list = format!("{{public [{}]}}", public.join(","));
    }
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.circom"));
    std::fs::write(
        &path,
        format!("pragma circom 2.2.0; {source} component main {list} = {main};"),
    )?;
    Plan::new(circuit::read(&path, checks)?)
}

type Shares = [Rep3SharedInput<Fr>; 3];

fn split(plan: &Plan, input: &Map<String, Json>) -> Result<Shares> {
    split_input(input.clone().into_iter().collect(), &plan.public_inputs)
}

/// What each operator does with its connections, all at the same time.
fn operators<T: Send>(
    nets: &[Vec<Local>; 3],
    work: impl Fn(usize, &[Local]) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    thread::scope(|scope| {
        let mut threads = vec![];
        for (id, nets) in nets.iter().enumerate() {
            let work = &work;
            threads.push(scope.spawn(move || work(id, nets)));
        }
        threads
            .into_iter()
            .map(|x| x.join().map_err(|_| eyre!("an operator panicked"))?)
            .collect()
    })
}

fn compute(
    plan: &Plan,
    shares: &Shares,
    nets: &[Vec<Local>; 3],
) -> Result<Vec<Rep3SharedWitness<Fr>>> {
    operators(nets, |id, nets| {
        run::run(plan, run::inputs(plan, shares[id].clone(), id)?, nets)
    })
}

fn connect() -> [Vec<Local>; 3] {
    Local::connect(CONNECTIONS, Duration::ZERO)
}

/// Combine the three witnesses. Each half of a share must match its copy.
fn combine(shares: &[Rep3SharedWitness<Fr>]) -> Result<Vec<Fr>> {
    let [a, b, c] = shares else {
        panic!("three operators")
    };
    ensure!(
        a.public_inputs == b.public_inputs && b.public_inputs == c.public_inputs,
        "public values differ"
    );
    for (this, last) in [(a, c), (b, a), (c, b)] {
        ensure!(
            this.witness
                .iter()
                .zip(&last.witness)
                .all(|(x, y)| x.b == y.a),
            "copies differ"
        );
    }
    let rest = combine_field_elements(&a.witness, &b.witness, &c.witness);
    Ok([a.public_inputs.clone(), rest].concat())
}

fn compare(found: &[Fr], expected: &[Fr]) -> Result<()> {
    ensure!(
        found.len() == expected.len(),
        "{} values and not {}",
        found.len(),
        expected.len()
    );
    let wrong = found.iter().zip(expected).filter(|(x, y)| x != y).count();
    ensure!(
        wrong == 0,
        "{wrong} of {} values differ from circom",
        expected.len()
    );
    Ok(())
}

fn numbers(words: &[String]) -> Vec<Fr> {
    words
        .iter()
        .map(|word| word.parse().expect("a field element"))
        .collect()
}

/// Add one to one operator's share of an input, and to nobody else's.
fn tamper(shares: &Shares, operator: usize) -> Shares {
    let mut shares = shares.clone();
    let share = shares[operator].values_mut().find_map(|value| match value {
        Rep3InputType::Shared(share) => Some(share),
        Rep3InputType::Public(_) => None,
    });
    share.expect("a secret input").a += Fr::one();
    shares
}

#[derive(Deserialize)]
struct Case {
    file: String,
    main: String,
    public: Vec<String>,
    input: Map<String, Json>,
    witness: Vec<String>,
}

fn cases() -> Vec<Case> {
    let text = std::fs::read_to_string(circuits().join("expected.json")).expect("the cases");
    serde_json::from_str(&text).expect("the cases")
}

#[test]
fn every_value_is_the_same_as_in_circom() -> Result<()> {
    for (i, case) in cases().iter().enumerate() {
        let source = include(&format!("{}.circom", case.file));
        let expected = numbers(&case.witness);
        for checks in [false, true] {
            let plan = plan(
                &format!("same-{i}"),
                &source,
                &case.public,
                &case.main,
                checks,
            )?;
            assert_eq!(checks && case.file == "operations", !plan.checks.is_empty());
            let shares = split(&plan, &case.input)?;
            let found = compute(&plan, &shares, &connect()).and_then(|x| combine(&x));
            found
                .and_then(|found| compare(&found, &expected))
                .map_err(|error| error.wrap_err(format!("case {i}, {}", case.main)))?;
            for operator in 0..3 {
                let found = compute(&plan, &tamper(&shares, operator), &connect());
                let found = found
                    .and_then(|x| combine(&x))
                    .and_then(|x| compare(&x, &expected));
                assert!(
                    found.is_err(),
                    "operator {operator} changed its share of case {i}"
                );
            }
        }
    }
    Ok(())
}

/// Batches larger than one frame allows are split.
#[test]
fn large_batches() -> Result<()> {
    let count = 1100u32;
    let known: Vec<Fr> = (0..count)
        .map(|i| {
            if i % 3 == 0 {
                Fr::zero()
            } else {
                -Fr::from(i).pow([9])
            }
        })
        .collect();
    let mut all = Operations {
        inputs: vec![("x".into(), count)],
        ..Operations::default()
    };
    all.constants = vec![Fr::from(12345u64)];
    all.ops = vec![Op::Input; count as usize];
    all.ops.push(Op::Constant(0));
    let mut expected = vec![];
    for (i, x) in (0..count).zip(&known) {
        let number = BigUint::from(*x);
        all.ops.push(Op::IsZero(i));
        expected.push(Fr::from(x.is_zero()));
        all.ops.push(Op::Bits(i, 63, 130));
        expected.push(Fr::from((&number >> 63) % (BigUint::from(1u8) << 130)));
        if i < 20 {
            all.ops.push(Op::Divide(i, count));
            expected.push(Fr::from(number / 12345u32));
        }
    }
    all.witness = (count + 1..all.ops.len() as u32)
        .map(Value::Shared)
        .collect();
    let plan = Plan::new(all)?;
    assert_eq!(plan.summary()["is_zero_batches"], 2);
    assert_eq!(plan.summary()["decompose_batches"], 2);
    assert_eq!(plan.summary()["divide_batches"], 3);
    let shares = share_field_elements(&known, &mut rand::thread_rng());
    let found = operators(&connect(), |id, nets| {
        run::run(&plan, shares[id].clone(), nets)
    })?;
    compare(&combine(&found)?, &expected)
}

#[test]
fn refuses_what_it_cannot_compute() {
    let refused = |i: usize, body: &str, reason: &str| {
        let inputs = "signal input a; signal input b[2]; signal output c;";
        let source = format!("template T() {{ {inputs} {body} }}");
        let error = plan(&format!("refuse-{i}"), &source, &[], "T()", false).err();
        let error = format!("{:?}", error.unwrap_or_else(|| panic!("accepted: {body}")));
        assert!(
            error.contains(reason) && error.contains("line 1"),
            "{body}: {error}"
        );
    };
    let bodies = [
        ("c <-- a < 5;", "this operator on secret values"),
        ("c <-- a << 5;", "this operator on secret values"),
        ("c <-- a | 5;", "this operator on secret values"),
        ("c <-- ~a;", "complement"),
        ("c <-- b[a];", "an index depends on a secret"),
        (
            "var i = 0; while (a != i) { i++; } c <-- i;",
            "the end of a loop",
        ),
        (
            "var i = 0; if (a) { i = 5 \\ a; } c <-- i;",
            "an integer division on one side",
        ),
    ];
    for (i, (body, reason)) in bodies.into_iter().enumerate() {
        refused(i, body, reason);
    }
}

#[test]
fn refuses_a_wrong_input_or_plan() -> Result<()> {
    let plan_of = |k| {
        plan(
            &format!("wrong-{k}"),
            &include("faults.circom"),
            &[],
            &format!("Gap({k})"),
            false,
        )
    };
    let (one, two) = (plan_of(1)?, plan_of(2)?);
    let input = |text| {
        split(
            &two,
            serde_json::from_value::<Json>(text)
                .unwrap()
                .as_object()
                .unwrap(),
        )
    };
    let id = |shares: Shares| run::inputs(&two, shares[0].clone(), 0);
    assert!(id(input(json!({"a": "3"}))?).is_ok());
    assert!(id(input(json!({"a": ["3"]}))?).is_ok());
    assert!(id(input(json!({}))?).is_err());
    assert!(id(input(json!({"a": "3", "b": "3"}))?).is_err());
    assert!(id(input(json!({"a": ["3", "4"]}))?).is_err());

    let mut other = one.clone();
    other.constants.push(Fr::from(77u64));
    let shares = input(json!({"a": "3"}))?;
    let found = operators(&connect(), |id, nets| {
        let plan = if id == 1 { &other } else { &one };
        run::run(plan, run::inputs(plan, shares[id].clone(), id)?, nets)
    });
    assert!(format!("{:?}", found.unwrap_err()).contains("different plan"));
    Ok(())
}

const RULE: &str = "template Rule() { signal input a; signal input b; signal output c; \
                    c <== a * b; a * a === b; }";

/// A `===` that does not hold passes unless the plan checks it.
#[test]
fn checks_conditions_on_request() -> Result<()> {
    for (b, checks, works) in [("9", true, true), ("8", true, false), ("8", false, true)] {
        let plan = plan(&format!("rule-{b}-{checks}"), RULE, &[], "Rule()", checks)?;
        let input = json!({"a": "3", "b": b});
        let shares = split(&plan, input.as_object().unwrap())?;
        let found = compute(&plan, &shares, &connect());
        assert_eq!(found.is_ok(), works);
        if let Err(error) = found {
            assert!(format!("{error:?}").contains("on line 1"));
        }
    }
    Ok(())
}

/// The proof enforces the conditions that the witness did not check.
/// `rule.zkey` is a proving key for `RULE`, for tests only.
#[test]
fn proves_only_a_right_witness() -> Result<()> {
    let plan = plan("proof", RULE, &[], "Rule()", false)?;
    let key = std::fs::read(circuits().join("rule.zkey"))?;
    let key = Key::read(&key[..])?;
    let prove = |b: &str, operator: Option<usize>| {
        let input = json!({"a": "3", "b": b});
        let shares = split(&plan, input.as_object().unwrap())?;
        let shares = operator.map_or(shares.clone(), |operator| tamper(&shares, operator));
        let witness = compute(&plan, &shares, &connect())?;
        operators(&Local::connect(2, Duration::ZERO), |id, nets| {
            key.prove(witness[id].clone(), nets.try_into()?)
        })
    };
    let proofs = prove("9", None)?;
    assert!(
        proofs
            .iter()
            .all(|(_, public)| *public == [Fr::from(27u64)])
    );
    for (proof, mut public) in proofs {
        let text = serde_json::to_string(&proof)?;
        key.verify(serde_json::from_str(&text)?, &public)?;
        public[0] += Fr::one();
        assert!(key.verify(proof, &public).is_err());
    }
    let refused = |b, operator| format!("{:?}", prove(b, operator).map(|_| ()).unwrap_err());
    assert!(refused("8", None).contains("does not verify"));
    for operator in 0..3 {
        refused("9", Some(operator));
    }
    Ok(())
}

/// A whole circuit from a directory with `main.circom`, `input.json` and
/// `witness.json`, which snarkjs exports. See the README.
#[test]
#[ignore = "takes minutes and needs WITNESS_DAY"]
fn day() -> Result<()> {
    let day = PathBuf::from(std::env::var("WITNESS_DAY")?);
    let read = |name: &str| std::fs::read_to_string(day.join(name));
    let round_trips = std::env::var("WITNESS_ROUND_TRIPS_MS").unwrap_or("0".into());
    let expected = numbers(&serde_json::from_str::<Vec<String>>(&read(
        "witness.json",
    )?)?);
    let plan = Plan::new(circuit::read(&day.join("main.circom"), false)?)?;
    println!("{}", json!(plan.summary()));
    let shares = split(&plan, &serde_json::from_str(&read("input.json")?)?)?;
    for round_trip in round_trips.split(',') {
        let delay = Duration::from_secs_f64(round_trip.parse::<f64>()? / 2000.0);
        let nets = Local::connect(CONNECTIONS, delay);
        let start = Instant::now();
        let found = compute(&plan, &shares, &nets)?;
        let seconds = start.elapsed().as_secs_f64();
        compare(&combine(&found)?, &expected)?;
        let sent = |net: &Local| {
            net.get_connection_stats()
                .iter()
                .map(|x| x.1.0)
                .sum::<usize>()
        };
        let sum = |of: &dyn Fn(&Local) -> usize| -> Vec<usize> {
            nets.iter().map(|nets| nets.iter().map(of).sum()).collect()
        };
        let report = BTreeMap::from([
            ("round_trip_ms", json!(round_trip)),
            ("seconds", json!(seconds)),
            ("same_values", json!(expected.len())),
            (
                "dependent_trips",
                json!(nets.iter().map(|x| x[0].trips()).max()),
            ),
            ("messages", json!(sum(&|net| net.messages() as usize))),
            ("sent_bytes", json!(sum(&sent))),
        ]);
        println!("{}", json!(report));
    }
    for operator in 0..3 {
        let found = compute(&plan, &tamper(&shares, operator), &connect());
        let error = found
            .and_then(|x| combine(&x))
            .and_then(|x| compare(&x, &expected));
        println!(
            "operator {operator} changed its share: {}",
            error.expect_err("the same values")
        );
    }
    Ok(())
}
