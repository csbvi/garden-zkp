//! Baby Jubjub with circomlib's generator, and EdDSA over Poseidon.
//! Timing is not constant. Use synthetic keys only.
use crate::field::{big, fr, parse, Fr};
use crate::poseidon::poseidon;
use crate::text;
use ark_ff::{AdditiveGroup, Field};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point(
    #[serde(with = "text")] pub Fr,
    #[serde(with = "text")] pub Fr,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub r: Point,
    #[serde(with = "text")]
    pub s: Fr,
}

const A: u64 = 168700;
const D: u64 = 168696;

/// Order of the prime subgroup.
pub fn order() -> BigUint {
    "2736030358979909402780800718157159386076813972158567259200215660948447373041"
        .parse()
        .expect("constant")
}

/// `G`, called `Base8` in circomlib.
pub fn generator() -> Point {
    Point(
        parse("5299619240641551281634865583518297030282874472190772894086521144482721001553")
            .expect("constant"),
        parse("16950150798460657717958625567821834550301663161624707787222815936182638968203")
            .expect("constant"),
    )
}

impl Point {
    pub const IDENTITY: Self = Self(Fr::ZERO, Fr::ONE);
    pub fn plus(self, q: Self) -> Self {
        let t = fr(D) * self.0 * q.0 * self.1 * q.1;
        let inverse = |x: Fr| x.inverse().expect("complete formula");
        Self(
            (self.0 * q.1 + self.1 * q.0) * inverse(Fr::ONE + t),
            (self.1 * q.1 - fr(A) * self.0 * q.0) * inverse(Fr::ONE - t),
        )
    }
    pub fn times(self, k: &BigUint) -> Self {
        (0..k.bits()).rev().fold(Self::IDENTITY, |acc, i| {
            let twice = acc.plus(acc);
            if k.bit(i) {
                twice.plus(self)
            } else {
                twice
            }
        })
    }
    pub fn on_curve(self) -> bool {
        let (x, y) = (self.0.square(), self.1.square());
        fr(A) * x + y == Fr::ONE + fr(D) * x * y
    }
    /// On the curve, in the prime subgroup and not the identity.
    pub fn valid(self) -> bool {
        self.on_curve() && self != Self::IDENTITY && self.times(&order()) == Self::IDENTITY
    }
}

/// A secret scalar below the subgroup order.
pub fn scalar(seed: Fr) -> BigUint {
    big(seed) % order()
}

pub fn public(secret: &BigUint) -> Point {
    generator().times(secret)
}

fn challenge(r: Point, key: Point, message: Fr) -> BigUint {
    big(poseidon(&[r.0, r.1, key.0, key.1, message]))
}

pub fn sign(secret: &BigUint, message: Fr) -> Signature {
    let key = public(secret);
    let nonce = scalar(poseidon(&[Fr::from(secret.clone()), message]));
    let r = public(&nonce);
    let s = (nonce + challenge(r, key, message) * 8u32 * secret) % order();
    Signature { r, s: Fr::from(s) }
}

/// `s·G = R + 8·h·A`, as in circomlib's `EdDSAPoseidonVerifier`.
pub fn verify(key: Point, message: Fr, sig: Signature) -> bool {
    key.on_curve()
        && sig.r.on_curve()
        && big(sig.s) < order()
        && key.times(&8u32.into()).0 != Fr::ZERO
        && generator().times(&big(sig.s))
            == sig.r.plus(
                key.times(&8u32.into())
                    .times(&challenge(sig.r, key, message)),
            )
}
