//! BN254 scalars. Values at or above the modulus are refused, never reduced.
pub use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use num_bigint::BigUint;

pub type Result<T> = std::result::Result<T, &'static str>;

pub fn fr(n: impl Into<Fr>) -> Fr {
    n.into()
}

pub fn big(x: Fr) -> BigUint {
    x.into_bigint().into()
}

pub fn from_big(n: &BigUint) -> Result<Fr> {
    if *n >= Fr::MODULUS.into() {
        return Err("not below the field modulus");
    }
    Ok(Fr::from(n.clone()))
}

/// Canonical unsigned decimal.
pub fn parse(s: &str) -> Result<Fr> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err("not a canonical decimal");
    }
    from_big(&s.parse().map_err(|_| "not a canonical decimal")?)
}

/// ASCII bytes read as a big-endian integer.
pub fn ascii(s: &str) -> Fr {
    Fr::from_be_bytes_mod_order(s.as_bytes())
}

pub fn small(x: Fr) -> Option<u64> {
    let n = x.into_bigint();
    (n.num_bits() <= 64).then(|| n.0[0])
}

pub fn is_zero(x: Fr) -> bool {
    x.is_zero()
}
