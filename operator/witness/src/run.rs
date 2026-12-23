//! One operator's side of a plan.

use std::{sync::mpsc::channel, thread};

use ark_bn254::Fr;
use ark_ff::{One, Zero};
use co_circom_types::{Rep3InputType, Rep3SharedInput, Rep3SharedWitness, SharedWitness};
use eyre::{Result, bail, ensure, eyre};
use mpc_core::{
    MpcState,
    protocols::rep3::{
        Rep3State,
        arithmetic::{
            add_public, local_mul_vec, mul_public, mul_vec, open_vec,
            promote_to_trivial_share as constant, rand, sub_public_by_shared,
        },
        conversion::A2BType,
        network::Rep3NetworkExt,
    },
};
use mpc_net::Network;

use crate::{
    batch::{self, Share},
    plan::{LANES, Local, MAX_POWER, Places, Plan, Step, Value, Work},
    wire::Counted,
};

/// Connections that a run needs.
pub const CONNECTIONS: usize = LANES + 1;

/// This operator's share of every input, in the order of the plan. `inputs`
/// is what the library's `split_input` makes: `name` for a single value and
/// `name[3]` for one of an array, counted through all its dimensions.
pub fn inputs(plan: &Plan, mut inputs: Rep3SharedInput<Fr>, id: usize) -> Result<Vec<Share>> {
    let id = id.try_into()?;
    let mut values = vec![];
    for (name, size) in &plan.inputs {
        for i in 0..*size {
            let mut value = inputs.remove(&format!("{name}[{i}]"));
            if *size == 1 {
                value = value.or_else(|| inputs.remove(name));
            }
            values.push(match value {
                Some(Rep3InputType::Public(value)) => constant(id, value),
                Some(Rep3InputType::Shared(share)) => share,
                None => bail!("no value for input {name}[{i}]"),
            });
        }
    }
    if let Some(name) = inputs.keys().next() {
        bail!("the circuit has no input {name}");
    }
    Ok(values)
}

/// Compute the shared witness. Every operator runs this at the same time with
/// the same plan. The outputs and public inputs of the circuit become public.
pub fn run<N: Network>(
    plan: &Plan,
    inputs: Vec<Share>,
    nets: &[Counted<N>],
) -> Result<Rep3SharedWitness<Fr>> {
    let [net, lanes @ ..] = nets else {
        bail!("no connection")
    };
    ensure!(
        lanes.len() == LANES,
        "a run needs {CONNECTIONS} connections"
    );
    same_plan(plan, net)?;
    let mut state = Rep3State::new(net, A2BType::default())?;
    thread::scope(|scope| {
        // Each lane has its own thread, connection and random numbers.
        let mut slow = vec![];
        for net in lanes {
            let mut state = state.fork(0)?;
            let (start, jobs) = channel::<(&Work, Vec<Share>, u64)>();
            let (done, results) = channel();
            scope.spawn(move || {
                for (work, values, trips) in jobs {
                    net.after(trips);
                    let result = batch::run(work, &values, net, &mut state);
                    if done.send((result, net.trips())).is_err() {
                        break;
                    }
                }
            });
            slow.push((start, results));
        }

        let mut masks = Masks::new(plan, net, &mut state)?;
        let mut values = Values::new(inputs, plan.places as usize);
        let mut opened = vec![];
        for step in &plan.steps {
            for lane in &step.finish {
                let (result, trips) = slow[*lane as usize]
                    .1
                    .recv()
                    .map_err(|_| eyre!("a lane stopped"))?;
                values.extend(result?);
                net.after(trips);
            }
            for local in &step.local {
                values.push(compute(
                    local,
                    &values,
                    &plan.constants,
                    &opened,
                    &masks,
                    &state,
                ));
            }
            masks.used += opened.len();
            for batch in &step.start {
                let of = |x: &u32| values.of(*x);
                let operands = match &batch.work {
                    Work::Bits(values, _) | Work::IsZero(values) => values.iter().map(of).collect(),
                    Work::Divide(pairs) => {
                        let dividends = pairs.iter().map(|(a, _)| of(a));
                        dividends.chain(pairs.iter().map(|(_, b)| of(b))).collect()
                    }
                };
                let start = &slow[batch.lane as usize].0;
                start
                    .send((&batch.work, operands, net.trips()))
                    .map_err(|_| eyre!("a lane stopped"))?;
            }
            opened = exchange(step, &mut values, &masks, net, &mut state)?;
            values.places.free(&step.free);
        }
        let of = |value: &Value| match value {
            Value::Constant(at) => constant(state.id, plan.constants[*at as usize]),
            Value::Shared(at) => values.of(*at),
        };
        if !plan.checks.is_empty() {
            let checks: Vec<Share> = plan.checks.iter().map(|check| of(&check.value)).collect();
            for (check, value) in plan.checks.iter().zip(open_vec(&checks, net)?) {
                ensure!(
                    value == Fr::from(check.expected),
                    "a condition of the circuit does not hold, on line {}",
                    check.line
                );
            }
        }
        let public: Vec<Share> = plan.public.iter().map(of).collect();
        Ok(SharedWitness {
            public_inputs: open_vec(&public, net)?,
            witness: plan.witness.iter().map(of).collect(),
        })
    })
}

/// The shares that a later step still needs.
struct Values {
    shares: Vec<Share>,
    places: Places,
}

impl Values {
    fn new(inputs: Vec<Share>, size: usize) -> Self {
        let mut values = Self {
            shares: Vec::with_capacity(size),
            places: Places::default(),
        };
        values.extend(inputs);
        values
    }

    fn of(&self, place: u32) -> Share {
        self.shares[place as usize]
    }

    fn push(&mut self, share: Share) {
        let place = self.places.take() as usize;
        if place == self.shares.len() {
            self.shares.push(share);
        } else {
            self.shares[place] = share;
        }
    }

    fn extend(&mut self, shares: impl IntoIterator<Item = Share>) {
        shares.into_iter().for_each(|share| self.push(share));
    }
}

fn same_plan<N: Network>(plan: &Plan, net: &Counted<N>) -> Result<()> {
    let digest = plan.digest()?;
    let others = [(net.id() + 1) % 3, (net.id() + 2) % 3];
    for id in others {
        net.send(id, &digest)?;
    }
    for id in others {
        ensure!(
            net.recv(id)? == digest,
            "operator {id} has a different plan"
        );
    }
    Ok(())
}

/// A random value and its powers for each opening of the run.
struct Masks {
    powers: Vec<[Share; MAX_POWER as usize]>,
    /// How many belong to steps that are over
    used: usize,
}

impl Masks {
    fn new<N: Network>(plan: &Plan, net: &Counted<N>, state: &mut Rep3State) -> Result<Self> {
        let count: usize = plan.steps.iter().map(|step| step.open.len()).sum();
        let mut powers = vec![];
        if count > 0 {
            let one: Vec<Share> = (0..count).map(|_| rand(state)).collect();
            let two = mul_vec(&one, &one, net, state)?;
            let both = mul_vec(
                &[&two[..], &two].concat(),
                &[&one[..], &two].concat(),
                net,
                state,
            )?;
            let (three, four) = both.split_at(count);
            let five = mul_vec(four, &one, net, state)?;
            powers = (0..count)
                .map(|i| [one[i], two[i], three[i], four[i], five[i]])
                .collect();
        }
        Ok(Self { powers, used: 0 })
    }
}

fn compute(
    local: &Local,
    values: &Values,
    constants: &[Fr],
    opened: &[Fr],
    masks: &Masks,
    state: &Rep3State,
) -> Share {
    let of = |x: u32| values.of(x);
    let known = |x: u32| constants[x as usize];
    match *local {
        Local::Constant(c) => constant(state.id, known(c)),
        Local::Add(a, b) => of(a) + of(b),
        Local::Sub(a, b) => of(a) - of(b),
        Local::AddConstant(a, c) => add_public(of(a), known(c), state.id),
        Local::SubFrom(c, a) => sub_public_by_shared(known(c), of(a), state.id),
        Local::Scale(a, c) => mul_public(of(a), known(c)),
        Local::Power(at, k) => {
            // The value is known + mask, so its power is a sum over powers of
            // the mask, each times something known.
            let known = opened[at as usize];
            let mut sum = Share::new(Fr::zero(), Fr::zero());
            let (mut rest, mut ways) = (Fr::one(), 1);
            let powers = &masks.powers[masks.used + at as usize];
            for i in (1..=k as usize).rev() {
                sum += mul_public(powers[i - 1], rest * Fr::from(ways as u64));
                // The next one: known^(k - i + 1), and k choose i - 1 ways
                rest *= known;
                ways = ways * i / (k as usize - i + 1);
            }
            add_public(sum, rest, state.id)
        }
    }
}

/// Everything of a step that takes one trip, in one message to each side.
fn exchange<N: Network>(
    step: &Step,
    values: &mut Values,
    masks: &Masks,
    net: &Counted<N>,
    state: &mut Rep3State,
) -> Result<Vec<Fr>> {
    let (products, inverses, openings) = (step.mul.len(), step.invert.len(), step.open.len());
    if products + inverses + openings == 0 {
        return Ok(vec![]);
    }
    let of = |x: u32| values.of(x);
    // The inverse of x is r / (x r), with x r in the open.
    let blinds: Vec<Share> = (0..inverses).map(|_| rand(state)).collect();
    let left: Vec<Share> = step
        .mul
        .iter()
        .map(|x| x.0)
        .chain(step.invert.iter().copied())
        .map(of)
        .collect();
    let right: Vec<Share> = step
        .mul
        .iter()
        .map(|x| of(x.1))
        .chain(blinds.iter().copied())
        .collect();
    let mut mine = local_mul_vec(&left, &right, state);
    let masks = &masks.powers[masks.used..];
    let hidden: Vec<Share> = step
        .open
        .iter()
        .zip(masks)
        .map(|(x, mask)| of(*x) - mask[0])
        .collect();
    mine.extend(hidden.iter().map(|x| x.b));

    net.send_next_many(&mine)?;
    if inverses > 0 {
        net.send_prev_many(&mine[products..products + inverses])?;
    }
    let theirs: Vec<Fr> = net.recv_prev_many()?;
    ensure!(theirs.len() == mine.len(), "a message of unexpected size");

    values.extend(
        mine.iter()
            .zip(&theirs)
            .take(products)
            .map(|(a, b)| Share::new(*a, *b)),
    );
    if inverses > 0 {
        let rest: Vec<Fr> = net.recv_next_many()?;
        ensure!(rest.len() == inverses, "a message of unexpected size");
        let parts = mine[products..].iter().zip(&theirs[products..]).zip(rest);
        let mut open: Vec<Fr> = parts.map(|((a, b), c)| *a + b + c).collect();
        ensure!(open.iter().all(|x| !x.is_zero()), "division by zero");
        ark_ff::batch_inversion(&mut open);
        values.extend(blinds.into_iter().zip(open).map(|(r, x)| mul_public(r, x)));
    }
    let theirs = &theirs[products + inverses..];
    Ok(hidden
        .iter()
        .zip(theirs)
        .map(|(x, c)| x.a + x.b + c)
        .collect())
}
