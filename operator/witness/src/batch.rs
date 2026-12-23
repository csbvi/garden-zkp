//! Many operations in the messages of one, from the library's own parts.

use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, PrimeField, Zero};
use eyre::{Result, eyre};
use fancy_garbling::{BinaryBundle, FancyBinary};
use mpc_core::protocols::rep3::{
    Rep3BigUintShare, Rep3PrimeFieldShare, Rep3State, binary,
    conversion::{bit_inject_many, y2b},
    id::PartyID,
    yao::{self, circuits::GarbledCircuits, evaluator::Rep3Evaluator, garbler::Rep3Garbler},
};
use mpc_net::Network;
use num_bigint::BigUint;

use crate::plan::Work;

pub type Share = Rep3PrimeFieldShare<Fr>;
const BITS: usize = Fr::MODULUS_BIT_SIZE as usize;

/// Carry out one batch. `values` holds the operands.
pub fn run<N: Network>(
    work: &Work,
    values: &[Share],
    net: &N,
    state: &mut Rep3State,
) -> Result<Vec<Share>> {
    match work {
        Work::Bits(_, parts) => bits(values, parts, net, state),
        Work::IsZero(_) => {
            let each = decompose(values, net, state)?;
            bit_inject_many(&binary::is_zero_many(each, net, state)?, net, state)
        }
        Work::Divide(_) => {
            let (a, b) = values.split_at(values.len() / 2);
            yao::field_int_div_many(a, b, net, state)
        }
    }
}

/// Parts of the bits of some values, each as (place, first bit, length).
fn bits<N: Network>(
    values: &[Share],
    parts: &[(u32, u8, u8)],
    net: &N,
    state: &mut Rep3State,
) -> Result<Vec<Share>> {
    let all = decompose(values, net, state)?;
    let mut single = vec![];
    for (value, from, size) in parts {
        let share = &all[*value as usize];
        let one = |x: &BigUint, bit: u8| BigUint::from(x.bit(bit.into()));
        let bits = *from..*from + *size;
        single
            .extend(bits.map(|bit| Rep3BigUintShare::new(one(&share.a, bit), one(&share.b, bit))));
    }
    let single = bit_inject_many(&single, net, state)?;
    let mut rest = &single[..];
    let mut out = Vec::with_capacity(parts.len());
    for (_, _, size) in parts {
        let (part, after) = rest.split_at(*size as usize);
        rest = after;
        let zero = Share::new(Fr::zero(), Fr::zero());
        let double = |x: Share| Share::new(x.a.double(), x.b.double());
        out.push(part.iter().rev().fold(zero, |sum, bit| double(sum) + *bit));
    }
    Ok(out)
}

/// The canonical bits of every value.
///
/// The library offers this conversion through a garbled circuit for one value,
/// and for many only the one that takes a trip for every level of an adder.
/// This is the first one with the values side by side in one circuit.
fn decompose<N: Network>(
    values: &[Share],
    net: &N,
    state: &mut Rep3State,
) -> Result<Vec<Rep3BigUintShare<Fr>>> {
    let delta = state.rngs.generate_random_garbler_delta(state.id);
    let [x01, x2] = yao::joint_input_arithmetic_added_many(values, delta, net, state)?;
    let sum = match state.id {
        PartyID::ID0 => {
            let mut evaluator = Rep3Evaluator::new(net);
            evaluator.receive_circuit()?;
            add(&mut evaluator, &x01, &x2)?
        }
        PartyID::ID1 | PartyID::ID2 => {
            let delta = delta.ok_or_else(|| eyre!("a garbler without an offset"))?;
            let mut garbler = Rep3Garbler::new_with_delta(net, state, delta);
            let sum = add(&mut garbler, &x01, &x2)?;
            garbler.send_circuit()?;
            sum
        }
    };
    // Only one operator sends here, so no message waits for another.
    sum.into_iter().map(|sum| y2b(sum, net, state)).collect()
}

fn add<G: FancyBinary>(
    circuit: &mut G,
    a: &BinaryBundle<G::Item>,
    b: &BinaryBundle<G::Item>,
) -> Result<Vec<BinaryBundle<G::Item>>>
where
    G::Error: std::fmt::Display,
{
    let mut sums = vec![];
    for (a, b) in a.wires().chunks(BITS).zip(b.wires().chunks(BITS)) {
        let (a, b) = (BinaryBundle::new(a.to_vec()), BinaryBundle::new(b.to_vec()));
        let sum = GarbledCircuits::adder_mod_p::<_, Fr>(circuit, &a, &b);
        sums.push(sum.map_err(|error| eyre!("a garbled circuit failed: {error}"))?);
    }
    Ok(sums)
}
