//! Poseidon over BN254 with the parameters circomlib uses. The constants come
//! from the Grain generator of the Poseidon paper, so no table is copied here.
use crate::field::Fr;
use ark_ff::{AdditiveGroup, BigInteger256, Field, PrimeField, Zero};
use std::sync::OnceLock;

const FULL: usize = 8;
/// Partial rounds for widths 2 to 17.
const PARTIAL: [usize; 16] = [
    56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68,
];

struct Parameters {
    constants: Vec<Fr>,
    matrix: Vec<Fr>,
}

struct Grain {
    state: [bool; 80],
    head: usize,
}

impl Grain {
    fn new(width: usize, partial: usize) -> Self {
        let fields = [
            (1, 2),
            (0, 4),
            (254, 12),
            (width, 12),
            (FULL, 10),
            (partial, 10),
        ];
        let mut state = [true; 80];
        let bits = fields
            .iter()
            .flat_map(|&(value, size)| (0..size).rev().map(move |i| value >> i & 1 == 1));
        state.iter_mut().zip(bits).for_each(|(s, b)| *s = b);
        let mut grain = Self { state, head: 0 };
        (0..160).for_each(|_| {
            grain.step();
        });
        grain
    }
    fn step(&mut self) -> bool {
        let bit = [62, 51, 38, 23, 13, 0]
            .iter()
            .fold(false, |b, i| b ^ self.state[(self.head + i) % 80]);
        self.state[self.head] = bit;
        self.head = (self.head + 1) % 80;
        bit
    }
    fn number(&mut self) -> BigInteger256 {
        let mut n = [0u64; 4];
        for i in (0..254).rev() {
            while !self.step() {
                self.step();
            }
            n[i / 64] |= u64::from(self.step()) << (i % 64);
        }
        BigInteger256::new(n)
    }
    fn below(&mut self) -> Fr {
        loop {
            if let Some(x) = Fr::from_bigint(self.number()) {
                return x;
            }
        }
    }
    fn reduced(&mut self) -> Fr {
        Fr::from(num_bigint::BigUint::from(self.number()))
    }
}

fn parameters(width: usize) -> &'static Parameters {
    static CACHE: [OnceLock<Parameters>; 16] = [const { OnceLock::new() }; 16];
    CACHE[width - 2].get_or_init(|| {
        let partial = PARTIAL[width - 2];
        let mut grain = Grain::new(width, partial);
        let constants = (0..(FULL + partial) * width)
            .map(|_| grain.below())
            .collect();
        let x: Vec<_> = (0..width).map(|_| grain.reduced()).collect();
        let y: Vec<_> = (0..width).map(|_| grain.reduced()).collect();
        let matrix = x
            .iter()
            .flat_map(|x| y.iter().map(move |y| (*x + y).inverse().expect("distinct")))
            .collect();
        Parameters { constants, matrix }
    })
}

pub fn permute(state: &mut [Fr]) {
    let width = state.len();
    let p = parameters(width);
    let rounds = FULL + PARTIAL[width - 2];
    let mut next = vec![Fr::ZERO; width];
    for (round, constants) in p.constants.chunks(width).enumerate() {
        state.iter_mut().zip(constants).for_each(|(s, c)| *s += c);
        let active = if (FULL / 2..rounds - FULL / 2).contains(&round) {
            1
        } else {
            width
        };
        for s in &mut state[..active] {
            *s *= s.square().square();
        }
        for (n, row) in next.iter_mut().zip(p.matrix.chunks(width)) {
            *n = row.iter().zip(state.iter()).map(|(m, s)| *m * s).sum();
        }
        state.copy_from_slice(&next);
    }
}

/// One hash of 1 to 16 inputs.
pub fn poseidon(inputs: &[Fr]) -> Fr {
    let mut state = vec![Fr::zero(); inputs.len() + 1];
    state[1..].copy_from_slice(inputs);
    permute(&mut state);
    state[0]
}

/// `P(a, b)`.
pub fn pair(a: Fr, b: Fr) -> Fr {
    poseidon(&[a, b])
}

/// `H(tag, x₁ … xₙ)`.
pub fn chain(tag: Fr, fields: &[Fr]) -> Fr {
    fields
        .iter()
        .fold(pair(tag, Fr::from(fields.len() as u64)), |h, x| pair(h, *x))
}

/// `W(tag, x₁ … xₙ)`.
pub fn wide(tag: Fr, fields: &[Fr]) -> Fr {
    let step = |inputs: &mut Vec<Fr>| {
        inputs.resize(inputs.len().max(3), Fr::zero());
        poseidon(inputs)
    };
    let (first, rest) = fields.split_at(fields.len().min(15));
    let mut inputs = vec![tag];
    inputs.extend(first);
    rest.chunks(15).fold(step(&mut inputs), |digest, part| {
        let mut inputs = vec![digest];
        inputs.extend(part);
        step(&mut inputs)
    })
}
