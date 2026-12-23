//! What the operators do, in order, for one circuit. A plan holds no secret.
//!
//! Every value has a place, which another value takes after its last use. An
//! operation on shares is either local, or part of the step's single exchange, or part
//! of a slower batch that runs beside the steps on a connection of its own.

use std::{collections::BTreeMap, mem::take};

use ark_bn254::Fr;
use eyre::{Result, ensure};
use mpc_core::serde_compat::{ark_de, ark_se};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// One operation, before it has a place in the plan. Operands are the numbers
/// of earlier operations; `u32`s named `constant` are places in the constants.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Input,
    Constant(u32),
    Add(u32, u32),
    Sub(u32, u32),
    /// value + constant
    AddConstant(u32, u32),
    /// constant - value
    SubFrom(u32, u32),
    /// value * constant
    Scale(u32, u32),
    Mul(u32, u32),
    /// A power of up to `MAX_POWER`. All powers of one value need one opening.
    Power(u32, u8),
    Invert(u32),
    /// Bits of the canonical representation, as a number: first bit and length
    Bits(u32, u8, u8),
    IsZero(u32),
    /// Quotient of the canonical representations, rounded down
    Divide(u32, u32),
}

pub const MAX_POWER: u8 = 5;

/// Connections for slow batches. One more carries the exchanges.
pub const LANES: usize = 6;

/// One-way trips that each batch takes, as measured with `Wire`.
const BITS_TRIPS: usize = 3;
const ZERO_TRIPS: usize = 13;
const DIVIDE_TRIPS: usize = 4;

/// A batch goes out in one frame, and the network takes frames of 64 MB.
const BITS_LIMIT: usize = 1024;
const ZERO_LIMIT: usize = 1024;
const DIVIDE_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum Local {
    Constant(u32),
    Add(u32, u32),
    Sub(u32, u32),
    AddConstant(u32, u32),
    SubFrom(u32, u32),
    Scale(u32, u32),
    /// A power of a value opened under a mask in the step before
    Power(u32, u8),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Work {
    /// Values, and the parts wanted as (place in the values, first bit, length)
    Bits(Vec<u32>, Vec<(u32, u8, u8)>),
    IsZero(Vec<u32>),
    Divide(Vec<(u32, u32)>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Batch {
    pub lane: u32,
    pub work: Work,
}

/// Results get their places in the order of these fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Step {
    /// Lanes whose oldest batch must be finished now
    pub finish: Vec<u32>,
    pub local: Vec<Local>,
    pub start: Vec<Batch>,
    pub mul: Vec<(u32, u32)>,
    pub invert: Vec<u32>,
    /// Values to open under a mask. They get no place.
    pub open: Vec<u32>,
    /// Places that nothing needs after this step
    pub free: Vec<u32>,
}

/// Hands out places. The planner and every operator do this alike, so a plan
/// need not say where each result goes.
#[derive(Default)]
pub struct Places {
    free: Vec<u32>,
    size: u32,
}

impl Places {
    pub fn take(&mut self) -> u32 {
        self.free.pop().unwrap_or_else(|| {
            self.size += 1;
            self.size - 1
        })
    }

    pub fn free(&mut self, places: &[u32]) {
        self.free.extend(places);
    }
}

impl Step {
    fn operands(&mut self) -> impl Iterator<Item = &mut u32> {
        let local = self.local.iter_mut().flat_map(|local| {
            let (a, b) = match local {
                Local::Constant(_) | Local::Power(..) => (None, None),
                Local::Add(a, b) | Local::Sub(a, b) => (Some(a), Some(b)),
                Local::AddConstant(a, _) | Local::SubFrom(_, a) | Local::Scale(a, _) => {
                    (Some(a), None)
                }
            };
            a.into_iter().chain(b)
        });
        let slow = self.start.iter_mut().flat_map(|batch| {
            let (one, two): (&mut [u32], &mut [(u32, u32)]) = match &mut batch.work {
                Work::Bits(values, _) | Work::IsZero(values) => (values, &mut []),
                Work::Divide(pairs) => (&mut [], pairs),
            };
            one.iter_mut()
                .chain(two.iter_mut().flat_map(|(a, b)| [a, b]))
        });
        let mul = self.mul.iter_mut().flat_map(|(a, b)| [a, b]);
        let rest = self.invert.iter_mut().chain(&mut self.open);
        local.chain(slow).chain(mul).chain(rest)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Value {
    Constant(u32),
    Shared(u32),
}

/// A condition of the circuit, for the option that checks them: whether the
/// value, which is zero or one, must be one.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Check {
    pub value: Value,
    pub expected: bool,
    pub line: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub constants: Vec<Fr>,
    /// Name and size of each input, in the order of their first values
    pub inputs: Vec<(String, u32)>,
    /// Inputs that the circuit declares public
    pub public_inputs: Vec<String>,
    pub steps: Vec<Step>,
    /// The most shares that an operator holds at a time
    pub places: u32,
    /// The constant one, the outputs and the public inputs
    pub public: Vec<Value>,
    pub witness: Vec<Value>,
    pub checks: Vec<Check>,
}

/// What a circuit asks for, in any valid order.
#[derive(Default)]
pub struct Operations {
    pub constants: Vec<Fr>,
    pub ops: Vec<Op>,
    pub inputs: Vec<(String, u32)>,
    pub public_inputs: Vec<String>,
    pub public: Vec<Value>,
    pub witness: Vec<Value>,
    pub checks: Vec<Check>,
}

impl Op {
    fn operands(self) -> impl Iterator<Item = u32> {
        let (a, b) = match self {
            Op::Input | Op::Constant(_) => (None, None),
            Op::Add(a, b) | Op::Sub(a, b) | Op::Mul(a, b) | Op::Divide(a, b) => (Some(a), Some(b)),
            Op::AddConstant(a, _)
            | Op::SubFrom(_, a)
            | Op::Scale(a, _)
            | Op::Power(a, _)
            | Op::Invert(a)
            | Op::Bits(a, ..)
            | Op::IsZero(a) => (Some(a), None),
        };
        a.into_iter().chain(b)
    }
}

/// Which operations something in the result depends on.
fn needed(all: &Operations) -> Vec<bool> {
    let mut live = vec![false; all.ops.len()];
    let checked = all.checks.iter().map(|check| &check.value);
    for value in all.public.iter().chain(&all.witness).chain(checked) {
        if let Value::Shared(at) = value {
            live[*at as usize] = true;
        }
    }
    for at in (0..all.ops.len()).rev() {
        if live[at] {
            all.ops[at].operands().for_each(|x| live[x as usize] = true);
        }
    }
    live
}

/// Replace x*x, x²*x² and the like by powers of x where a third power or more
/// is wanted. A chain of three products then takes one trip.
fn powers(ops: &mut [Op], live: &[bool]) {
    let mut power: BTreeMap<u32, (u32, u8)> = BTreeMap::new();
    let mut highest: BTreeMap<u32, u8> = BTreeMap::new();
    for (at, op) in ops.iter().enumerate().filter(|(at, _)| live[*at]) {
        let Op::Mul(a, b) = *op else { continue };
        let of = |x: u32| power.get(&x).copied().unwrap_or((x, 1));
        let choices = [
            (of(a), of(b)),
            (of(a), (b, 1)),
            ((a, 1), of(b)),
            ((a, 1), (b, 1)),
        ];
        let same = |((x, i), (y, j)): &((u32, u8), (u32, u8))| x == y && i + j <= MAX_POWER;
        if let Some(((base, i), (_, j))) = choices.into_iter().find(same) {
            power.insert(at as u32, (base, i + j));
            let most = highest.entry(base).or_default();
            *most = (*most).max(i + j);
        }
    }
    for (at, (base, k)) in power {
        if highest[&base] > 2 {
            ops[at as usize] = Op::Power(base, k);
        }
    }
}

/// Operations that wait for a lane.
#[derive(Default)]
struct Waiting {
    bits: BTreeMap<u32, Vec<(u8, u8, u32)>>,
    zero: Vec<u32>,
    divide: Vec<u32>,
}

/// Turn the numbers of values into places. `keep` marks in a list of last uses
/// what must stay to the end. Returns the place of every value, and how many
/// places there are.
fn give_places(
    steps: &mut [Step],
    inputs: u32,
    results: &[u32],
    keep: impl FnOnce(&mut [u32]),
) -> (Vec<u32>, u32) {
    let values = (inputs + results.iter().sum::<u32>()) as usize;
    let mut last = vec![0; values];
    for (now, step) in steps.iter_mut().enumerate() {
        step.operands().for_each(|x| last[*x as usize] = now as u32);
    }
    keep(&mut last);
    let mut places = Places::default();
    let mut place: Vec<u32> = (0..inputs).map(|_| places.take()).collect();
    for (now, (step, results)) in steps.iter_mut().zip(results).enumerate() {
        place.extend((0..*results).map(|_| places.take()));
        let mut free = vec![];
        for x in step.operands() {
            let value = *x as usize;
            *x = place[value];
            if last[value] == now as u32 {
                // Only once, however often the step uses it
                last[value] = u32::MAX;
                free.push(place[value]);
            }
        }
        places.free(&free);
        step.free = free;
    }
    (place, places.size)
}

impl Plan {
    /// Start every operation as soon as its operands are known.
    pub fn new(mut all: Operations) -> Result<Self> {
        ensure!(
            all.ops.len() < u32::MAX as usize,
            "the circuit has too many operations"
        );
        let live = needed(&all);
        powers(&mut all.ops, &live);
        let live = needed(&all);
        let ops = &all.ops;

        // Who waits for whom.
        let mut missing = vec![0u32; ops.len()];
        let mut first = vec![0usize; ops.len() + 1];
        for (at, op) in ops.iter().enumerate().filter(|(at, _)| live[*at]) {
            for x in op.operands() {
                missing[at] += 1;
                first[x as usize + 1] += 1;
            }
        }
        for at in 0..ops.len() {
            first[at + 1] += first[at];
        }
        let mut users = vec![0u32; first[ops.len()]];
        let mut fill = first.clone();
        for (at, op) in ops.iter().enumerate().filter(|(at, _)| live[*at]) {
            for x in op.operands() {
                users[fill[x as usize]] = at as u32;
                fill[x as usize] += 1;
            }
        }
        drop(fill);

        const NONE: u32 = u32::MAX;
        let mut number = vec![NONE; ops.len()];
        let mut values = 0u32;
        let mut ready = vec![];
        for (at, op) in ops.iter().enumerate() {
            if *op == Op::Input {
                number[at] = values;
                values += 1;
                ready.extend(&users[first[at]..first[at + 1]]);
            } else if live[at] && missing[at] == 0 {
                ready.push(at as u32);
                missing[at] = 1;
            }
        }
        ensure!(
            values == all.inputs.iter().map(|input| input.1).sum::<u32>(),
            "the inputs do not match the circuit"
        );

        let inputs = values;
        let mut steps: Vec<Step> = vec![];
        // How many values each step adds
        let mut results = vec![];
        let mut waiting = Waiting::default();
        // For each lane, when its batch ends and which operations it computes.
        let mut lanes: Vec<Option<(usize, Vec<u32>)>> = vec![None; LANES];
        // Results of the last exchange, and places of the last openings.
        let mut opened: Vec<u32> = vec![];
        let mut place = BTreeMap::new();
        for now in 0.. {
            let before = values;
            let mut step = Step::default();
            for (lane, busy) in lanes.iter_mut().enumerate() {
                if busy.as_ref().is_some_and(|(end, _)| *end == now) {
                    let (_, done) = busy.take().expect("a batch");
                    step.finish.push(lane as u32);
                    for at in done {
                        number[at as usize] = values;
                        values += 1;
                        ready.extend(&users[first[at as usize]..first[at as usize + 1]]);
                    }
                }
            }
            // Powers of the last openings come first: they need nothing else.
            let mut local = take(&mut opened);
            let mut exchange = (vec![], vec![]);
            let mut open = vec![];
            while !local.is_empty() || !ready.is_empty() {
                for at in take(&mut local) {
                    let n = |x: u32| number[x as usize];
                    step.local.push(match ops[at as usize] {
                        Op::Constant(c) => Local::Constant(c),
                        Op::Add(a, b) => Local::Add(n(a), n(b)),
                        Op::Sub(a, b) => Local::Sub(n(a), n(b)),
                        Op::AddConstant(a, c) => Local::AddConstant(n(a), c),
                        Op::SubFrom(c, a) => Local::SubFrom(c, n(a)),
                        Op::Scale(a, c) => Local::Scale(n(a), c),
                        Op::Power(a, k) => Local::Power(place[&a], k),
                        _ => unreachable!("not a local operation"),
                    });
                    number[at as usize] = values;
                    values += 1;
                    ready.extend(&users[first[at as usize]..first[at as usize + 1]]);
                }
                for at in take(&mut ready) {
                    let left = &mut missing[at as usize];
                    *left -= 1;
                    if *left > 0 {
                        continue;
                    }
                    match ops[at as usize] {
                        Op::Mul(..) => exchange.0.push(at),
                        Op::Invert(_) => exchange.1.push(at),
                        Op::Power(..) => open.push(at),
                        Op::Bits(a, from, size) => {
                            waiting.bits.entry(a).or_default().push((from, size, at))
                        }
                        Op::IsZero(_) => waiting.zero.push(at),
                        Op::Divide(..) => waiting.divide.push(at),
                        _ => local.push(at),
                    }
                }
            }
            let n = |x: &u32| number[*x as usize];
            for (lane, busy) in lanes
                .iter_mut()
                .enumerate()
                .filter(|(_, busy)| busy.is_none())
            {
                let (work, trips, done) = if !waiting.bits.is_empty() {
                    let mut asked = take(&mut waiting.bits);
                    if let Some(next) = asked.keys().nth(BITS_LIMIT).copied() {
                        waiting.bits = asked.split_off(&next);
                    }
                    let mut done = vec![];
                    let mut bits = vec![];
                    for (i, wanted) in asked.values().enumerate() {
                        for (from, size, at) in wanted {
                            bits.push((i as u32, *from, *size));
                            done.push(*at);
                        }
                    }
                    (
                        Work::Bits(asked.keys().map(n).collect(), bits),
                        BITS_TRIPS,
                        done,
                    )
                } else if !waiting.zero.is_empty() {
                    let size = waiting.zero.len().min(ZERO_LIMIT);
                    let done: Vec<u32> = waiting.zero.drain(..size).collect();
                    let of = |at: &u32| ops[*at as usize].operands().next().expect("one operand");
                    (
                        Work::IsZero(done.iter().map(|at| n(&of(at))).collect()),
                        ZERO_TRIPS,
                        done,
                    )
                } else if !waiting.divide.is_empty() {
                    let size = waiting.divide.len().min(DIVIDE_LIMIT);
                    let done: Vec<u32> = waiting.divide.drain(..size).collect();
                    let pair = |at: &u32| match ops[*at as usize] {
                        Op::Divide(a, b) => (n(&a), n(&b)),
                        _ => unreachable!("not a division"),
                    };
                    (
                        Work::Divide(done.iter().map(pair).collect()),
                        DIVIDE_TRIPS,
                        done,
                    )
                } else {
                    break;
                };
                step.start.push(Batch {
                    lane: lane as u32,
                    work,
                });
                *busy = Some((now + trips, done));
            }
            place.clear();
            for at in &open {
                let base = ops[*at as usize].operands().next().expect("one operand");
                place.entry(base).or_insert_with(|| {
                    step.open.push(n(&base));
                    step.open.len() as u32 - 1
                });
            }
            opened = open;
            let (mul, invert) = exchange;
            for at in &mul {
                if let Op::Mul(a, b) = ops[*at as usize] {
                    step.mul.push((n(&a), n(&b)));
                }
            }
            for at in &invert {
                step.invert
                    .extend(ops[*at as usize].operands().map(|x| n(&x)));
            }
            for at in mul.iter().chain(&invert) {
                number[*at as usize] = values;
                values += 1;
                ready.extend(&users[first[*at as usize]..first[*at as usize + 1]]);
            }
            let busy = lanes.iter().any(Option::is_some);
            steps.push(step);
            results.push(values - before);
            if ready.is_empty() && opened.is_empty() && !busy {
                break;
            }
        }
        let unplaced = (0..ops.len()).any(|at| live[at] && number[at] == NONE);
        ensure!(!unplaced, "an operation never became ready");

        let (kept, places) = give_places(&mut steps, inputs, &results, |last| {
            let checked = all.checks.iter().map(|check| &check.value);
            for value in all.public.iter().chain(&all.witness).chain(checked) {
                if let Value::Shared(at) = value {
                    last[number[*at as usize] as usize] = NONE;
                }
            }
        });
        let place = |value: Value| match value {
            Value::Shared(at) => Value::Shared(kept[number[at as usize] as usize]),
            constant => constant,
        };
        Ok(Self {
            steps,
            places,
            public: all.public.into_iter().map(place).collect(),
            witness: all.witness.into_iter().map(place).collect(),
            checks: all
                .checks
                .into_iter()
                .map(|check| Check {
                    value: place(check.value),
                    ..check
                })
                .collect(),
            constants: all.constants,
            inputs: all.inputs,
            public_inputs: all.public_inputs,
        })
    }

    /// Operators compare this before they start: different plans would give
    /// wrong values.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let mut hash = Sha3_256::new();
        bincode::serialize_into(&mut hash, self)?;
        Ok(hash.finalize().into())
    }

    /// Operations by kind, and the number of steps.
    pub fn summary(&self) -> BTreeMap<&'static str, usize> {
        let mut count = BTreeMap::from([
            ("steps", self.steps.len()),
            ("places", self.places as usize),
        ]);
        for step in &self.steps {
            *count.entry("local").or_default() += step.local.len();
            *count.entry("mul").or_default() += step.mul.len();
            *count.entry("invert").or_default() += step.invert.len();
            *count.entry("open").or_default() += step.open.len();
            for batch in &step.start {
                let (name, batches, size) = match &batch.work {
                    Work::Bits(values, parts) => {
                        *count.entry("bits").or_default() +=
                            parts.iter().map(|x| x.2 as usize).sum::<usize>();
                        ("decompose", "decompose_batches", values.len())
                    }
                    Work::IsZero(values) => ("is_zero", "is_zero_batches", values.len()),
                    Work::Divide(pairs) => ("divide", "divide_batches", pairs.len()),
                };
                *count.entry(name).or_default() += size;
                *count.entry(batches).or_default() += 1;
            }
        }
        count
    }
}
