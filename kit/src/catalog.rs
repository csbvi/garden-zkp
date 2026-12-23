//! The terms of every node for every day, from what was published.
use anyhow::{Error, Result};
use vault_model::encoding::Entry;
use vault_model::rules::{Catalog, Shape};

#[derive(Clone, Debug)]
pub struct Catalogs {
    shape: Shape,
    first: u64,
    days: Vec<Catalog>,
}

impl Catalogs {
    pub fn new(shape: Shape, first: u64) -> Self {
        let days = vec![Catalog::new(&shape)];
        Self { shape, first, days }
    }
    fn add(&mut self, published: &[Entry]) -> Result<()> {
        // The vault has checked who is active.
        let active = vec![true; self.shape.members];
        let last = self.days.last().expect("the first day");
        let next = last.next(&self.shape, published, &active);
        self.days.push(next.map_err(Error::msg)?);
        Ok(())
    }
    fn reach(&mut self, day: u64) -> Result<()> {
        while self.first + (self.days.len() as u64) <= day {
            self.add(&[])?;
        }
        Ok(())
    }
    pub fn publish(&mut self, day: u64, entries: &[Entry]) -> Result<()> {
        self.reach(day - 1)?;
        self.days.truncate((day - self.first) as usize);
        self.add(entries)
    }
    /// A day without a publication carries the last one forward.
    pub fn of(&mut self, day: u64) -> Result<Vec<Entry>> {
        self.reach(day)?;
        Ok(self.days[(day - self.first) as usize].entries.clone())
    }
}
