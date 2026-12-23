//! Cairo's serialization of the values the vault takes and returns.
use anyhow::{anyhow, ensure, Context, Result};
use num_bigint::BigUint;
use starknet_rust::core::types::Felt;
use vault_model::field::{big, from_big, Fr};
use vault_model::jubjub::Point;

/// An address or another value below the Starknet prime.
pub fn felt(x: Fr) -> Felt {
    Felt::from_bytes_be_slice(&big(x).to_bytes_be())
}
pub fn fr(x: Felt) -> Fr {
    from_big(&BigUint::from_bytes_be(&x.to_bytes_be())).expect("the Starknet prime is smaller")
}

/// Arguments of a call.
#[derive(Clone, Debug, Default)]
pub struct Args(pub Vec<Felt>);

impl Args {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn felt(mut self, x: impl Into<Felt>) -> Self {
        self.0.push(x.into());
        self
    }
    pub fn wide(mut self, x: Fr) -> Self {
        let n = big(x);
        let low = &n & BigUint::from(u128::MAX);
        for half in [low, n >> 128] {
            self.0.push(Felt::from_bytes_be_slice(&half.to_bytes_be()));
        }
        self
    }
    pub fn point(self, p: Point) -> Self {
        self.wide(p.0).wide(p.1)
    }
    pub fn list<T>(self, items: &[T], add: impl Fn(Self, &T) -> Self) -> Self {
        let start = self.felt(items.len() as u64);
        items.iter().fold(start, add)
    }
    pub fn wides(self, items: &[Fr]) -> Self {
        self.list(items, |args, x| args.wide(*x))
    }
    pub fn felts(self, items: &[Felt]) -> Self {
        self.list(items, |args, x| args.felt(*x))
    }
}

/// Reads values in the order Cairo wrote them.
#[derive(Clone, Debug)]
pub struct Reader(std::vec::IntoIter<Felt>);

impl Reader {
    pub fn new(felts: Vec<Felt>) -> Self {
        Self(felts.into_iter())
    }
    pub fn felt(&mut self) -> Result<Felt> {
        self.0.next().context("the answer is too short")
    }
    pub fn number(&mut self) -> Result<u64> {
        let x = self.felt()?;
        u64::try_from(x).map_err(|_| anyhow!("{x} is not a u64"))
    }
    pub fn flag(&mut self) -> Result<bool> {
        Ok(self.number()? != 0)
    }
    pub fn address(&mut self) -> Result<Fr> {
        Ok(fr(self.felt()?))
    }
    pub fn fr(&mut self) -> Result<Fr> {
        let halves = [self.felt()?, self.felt()?];
        let [low, high] = halves.map(|x| BigUint::from_bytes_be(&x.to_bytes_be()));
        from_big(&(low + (high << 128))).map_err(anyhow::Error::msg)
    }
    /// A u256 that holds an amount.
    pub fn wide(&mut self) -> Result<u64> {
        let low = self.number()?;
        ensure!(self.felt()? == Felt::ZERO, "amount above 64 bits");
        Ok(low)
    }
    pub fn point(&mut self) -> Result<Point> {
        Ok(Point(self.fr()?, self.fr()?))
    }
    pub fn many<T>(&mut self, read: impl Fn(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        (0..self.number()?).map(|_| read(self)).collect()
    }
}
