//! Compare a joint witness with the one of ordinary circom.
//!
//! Whoever holds all three shares knows every value. This is for synthetic
//! inputs only, and no operator uses it.

use ark_bn254::Fr;
use ark_ff::One;
use co_circom_types::{Rep3InputType, Rep3SharedInput, Rep3SharedWitness};
use eyre::{Result, bail, ensure};
use mpc_core::protocols::rep3::combine_field_elements;

/// Combine three shares and compare every value. Both copies of each part of a
/// share must agree too. Returns how many values are the same.
pub fn compare(shares: &[Rep3SharedWitness<Fr>], expected: &[Fr]) -> Result<usize> {
    let [a, b, c] = shares else {
        bail!("three operators have a share")
    };
    ensure!(
        a.public_inputs == b.public_inputs && b.public_inputs == c.public_inputs,
        "public values differ between operators"
    );
    for (this, last) in [(a, c), (b, a), (c, b)] {
        let mut pairs = this.witness.iter().zip(&last.witness);
        ensure!(
            this.witness.len() == last.witness.len() && pairs.all(|(x, y)| x.b == y.a),
            "copies of a share differ between operators"
        );
    }
    let rest = combine_field_elements(&a.witness, &b.witness, &c.witness);
    let found = a.public_inputs.iter().chain(&rest);
    let count = a.public_inputs.len() + rest.len();
    ensure!(
        count == expected.len(),
        "{count} values and not {}",
        expected.len()
    );
    let wrong = found.zip(expected).filter(|(x, y)| x != y).count();
    ensure!(wrong == 0, "{wrong} of {count} values differ from circom");
    Ok(count)
}

/// Add one to one operator's share of an input, and to nobody else's.
pub fn tamper(share: &mut Rep3SharedInput<Fr>) -> Result<()> {
    for value in share.values_mut() {
        if let Rep3InputType::Shared(share) = value {
            share.a += Fr::one();
            return Ok(());
        }
    }
    bail!("the input has no secret value")
}
